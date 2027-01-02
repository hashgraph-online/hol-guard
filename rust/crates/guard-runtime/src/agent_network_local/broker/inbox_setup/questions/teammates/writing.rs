//! Written questions use a separate, explicit permission. A peer can read
//! only the brief approved locally for this invitation, epoch and task.
use super::*;

pub(super) const READY: &str = "writing-ready-v1";

pub(super) fn valid_message(text: &str) -> bool {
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

impl Dispatch<'_> {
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

    pub(super) fn save_brief(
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
        Ok((updated, result))
    }
}
