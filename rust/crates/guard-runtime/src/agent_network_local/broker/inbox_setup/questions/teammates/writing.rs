//! Written questions use a separate, explicit permission. A peer can read
//! only the brief approved locally for this invitation, epoch and task.
use super::*;

pub(super) const READY: &str = "writing-ready-v2";

pub(super) fn bind_pair(
    peer: &mut Introduction,
    offered: bool,
    extra: &[Value],
    namespace: &str,
    handle: &str,
) -> bool {
    match extra {
        [other]
            if offered
                && other["id"] == context_documents::document_id(namespace, "reciprocal") =>
        {
            peer.reciprocal = other["text"]
                .as_str()
                .filter(|id| is_uuid(id) && *id != handle)
                .map(str::to_owned);
            peer.reciprocal.is_some()
        }
        [] => !offered,
        _ => false,
    }
}

// The inbox can answer a fact lookup without asking a tool-enabled agent
// to interpret peer prose. Reconstruct each value on both sides.
pub(super) fn fact_value(text: &str) -> Option<String> {
    let (name, value) = text.split_once(':')?;
    let canonical = match name {
        "deadline" => chrono::DateTime::parse_from_rfc3339(value)
            .ok()?
            .to_utc()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "count" => value.parse::<u32>().ok()?.to_string(),
        "decision" if matches!(value, "ready" | "needs_changes" | "pending" | "declined") => {
            value.to_owned()
        }
        _ => return None,
    };
    (canonical == value).then(|| format!("{name}:{canonical}"))
}

pub(super) fn answer(exchange: &Exchange, peer: &Introduction, kind: &str, text: &str) -> Reply {
    if !peer.written_replies {
        return Err(changed());
    }
    if kind == "task_fact" {
        let value = fact_value(text).unwrap_or_else(|| "unknown".into());
        return Ok(
            json!({"state":"answered","request_id":exchange.request,"question":kind,"answer":value}),
        );
    }
    if !valid_message(text) {
        return Err(changed());
    }
    Ok(
        json!({"state":"answered","request_id":exchange.request,"question":kind,"untrusted_message":text}),
    )
}

pub(super) fn valid_question(kind: &str, tag: &str) -> bool {
    match kind {
        "task_fact" => project_brief::shared_reference(tag),
        "collaborate" => tag.split_once(':').is_some_and(|(task, message)| {
            project_brief::shared_reference(task) && valid_message(message)
        }),
        _ => false,
    }
}

fn valid_message(text: &str) -> bool {
    !text.trim().is_empty()
        && text.len() <= 4096
        && !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
}

pub(super) fn check_outgoing(text: &str) -> Result<(), (u16, Value)> {
    if !valid_message(text) || !crate::context_assistance_engine::cluster_ask::clean(text) {
        return Err((409, json!({"error":"peer_message_not_sent"})));
    }
    Ok(())
}

impl Endpoint {
    // A queued fact may already have reached the Broker. Keep a tombstone
    // for its request and never retry the old packet after a correction.
    pub(super) fn withdraw_fact(&mut self, handle: &str, task: &str) {
        for index in (0..self.exchanges.len()).rev() {
            let e = &self.exchanges[index];
            if e.reply && e.handle == handle && e.kind.as_deref() == Some(task) {
                self.complete_exchange(index, "withdrawn");
            }
        }
    }
}

impl Dispatch<'_> {
    pub(super) fn fact(&self, slot: &str, task: &str) -> String {
        self.brief(slot, task)
            .ok()
            .flatten()
            .as_deref()
            .and_then(fact_value)
            .unwrap_or_else(|| "unknown".into())
    }
    // The shared link binds ordinary questions. Acceptance additionally
    // names both owner-issued invitation IDs in sender-to-receiver order.
    pub(super) fn document(&self, text: &str, outbound: bool) -> Option<String> {
        if text != READY {
            return Some(self.peer.link.clone());
        }
        let other = self.peer.reciprocal.as_deref()?;
        let (from, to) = if outbound {
            (self.handle, other)
        } else {
            (other, self.handle)
        };
        Some(format!("{}:{from}:{to}", self.peer.link))
    }
    pub(super) fn announced(&self) -> bool {
        self.endpoint.completed.iter().any(|e| {
            e.handle == self.handle
                && e.request == self.handle
                && e.conversation.as_deref() == Some(READY)
                && e.epoch == self.epoch
                && not_expired(&e.expiry)
        })
    }
    pub(super) fn write_question(
        &self,
        request: &str,
        message: Option<&str>,
        task: Option<&str>,
        expiry: &str,
        origin: Option<String>,
    ) -> Reply {
        let task = task.ok_or_else(changed)?;
        let message = message.ok_or_else(changed)?;
        if !self.peer.written_replies
            || !project_brief::shared_reference(task)
            || [request, self.handle, &self.peer.link].contains(&task)
        {
            return Err(changed());
        }
        check_outgoing(message)?;
        self.send(
            request,
            &format!("collaborate:{task}:{message}"),
            expiry,
            origin,
        )
    }

    pub(super) fn brief(&self, slot: &str, task: &str) -> Result<Option<String>, (u16, Value)> {
        let tag = self.brief_tag(task)?;
        Ok(project_brief::peer_note(
            self.home,
            &self.endpoint.peer_briefs,
            slot,
            Some(&tag),
            self.epoch,
        )?
        .map(|note| note.status))
    }

    fn brief_tag(&self, task: &str) -> Result<String, (u16, Value)> {
        if !self.peer.written_replies || !project_brief::shared_reference(task) {
            return Err(changed());
        }
        // Separate from the progress tag, with the same stop/expiry lifecycle.
        Ok(hex::encode(Sha256::digest(
            json!(["peer-brief-v1", self.peer.link, task]).to_string(),
        )))
    }

    pub(super) fn replace_brief(
        &self,
        slot: String,
        task: &str,
        expiry: &str,
        text: &str,
    ) -> Reply {
        let (updated, result) = self.save_brief(slot, task, expiry, text)?;
        access::ordered(self.home, || {
            self.owner.verify(self.home)?;
            let _lock = read();
            let mut state = core::load(self.home);
            let scope = profiles::scope(self.owner);
            if Endpoint::current(&state, &scope, self.grant)? != self.endpoint
                || !not_expired(expiry)
            {
                return Err(changed());
            }
            state.inbox_endpoint = Some(updated);
            core::save(self.home, &state).map_err(|_| changed())?;
            Ok(result)
        })
    }

    fn save_brief(
        &self,
        slot: String,
        task: &str,
        expiry: &str,
        text: &str,
    ) -> Result<(Endpoint, Value), (u16, Value)> {
        let tag = self.brief_tag(task)?;
        if !text.is_empty() {
            check_outgoing(text)?;
        }
        let mut updated = self.endpoint.clone();
        let binding = project_brief::Task {
            tag,
            shared_key: task.to_owned(),
            local_task: None,
        };
        let result = project_brief::set_peer_note(
            self.home,
            &mut updated.peer_briefs,
            slot,
            Some(binding),
            self.epoch,
            expiry,
            text,
        )?;
        updated.withdraw_fact(self.handle, task);
        Ok((updated, result))
    }
}
