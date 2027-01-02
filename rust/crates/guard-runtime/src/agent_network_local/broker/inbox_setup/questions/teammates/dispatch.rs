//! Journal each outgoing question or reply before transport and reuse its packet on retry.
use super::*;

// Only a peer send and a stop share this fence. Never hold the journal or
// state mutex across transport. Contention is reported before claiming a stop.
pub(super) fn ordered<T>(
    home: &Path,
    operation: impl FnOnce() -> Result<T, (u16, Value)>,
) -> Result<T, (u16, Value)> {
    let lock =
        crate::resident_state::private_lock_file(&home.join(".cluster-peer-send.lock"), home)
            .map_err(|_| changed())?;
    #[cfg(windows)]
    let (lock, _directory_binding) = lock;
    crate::resident_state::try_lock_exclusive_briefly(&lock)
        .map_err(|_| (409, json!({"error":"peer_delivery_busy"})))?;
    operation()
}

// Follow-ups use a pair-specific tag. An omitted key means project-wide progress.
pub(super) fn task_tag(link: &str, task: Option<&str>) -> Result<Option<String>, (u16, Value)> {
    task.map(|key| {
        if key.is_empty()
            || key.len() > 256
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err((409, json!({"error":"peer_task_invalid"})));
        }
        Ok(hex::encode(Sha256::digest(
            json!(["peer-task-v1", link, key]).to_string(),
        )))
    })
    .transpose()
}

pub(super) fn status_value(value: &str) -> bool {
    matches!(
        value,
        "not_started" | "working" | "needs_help" | "ready" | "done" | "unknown"
    )
}

use super::writing::valid_message;

// Only an explicitly approved writing invitation may carry a message.
fn question_kind<'a>(text: &'a str, peer: &Introduction) -> Option<&'a str> {
    if text == "status" {
        return Some("status");
    }
    let (kind, tag) = text.split_once(':')?;
    if kind == "collaborate" {
        let (task, message) = tag.split_once(':')?;
        return (peer.written_replies
            && project_brief::shared_reference(task)
            && valid_message(message))
        .then_some(kind);
    }
    // An introduction carries only an opaque task reference. A recipient
    // must never infer or disclose an existing note from this request.
    if kind == "invite_help" {
        return (peer.task_coordination
            && peer.task_introductions
            && project_brief::shared_reference(tag))
        .then_some(kind);
    }
    if !delivery::is_digest(tag) {
        return None;
    }
    match kind {
        "status" => Some("status"),
        "offer_help" | "request_help" | "request_review" if peer.task_coordination => Some(kind),
        _ => None,
    }
}

pub(super) fn decision(kind: &str, text: &str) -> bool {
    match kind {
        "invite_help" | "request_help" | "offer_help" => {
            matches!(text, "available" | "declined" | "unknown")
        }
        "request_review" => matches!(text, "ready" | "needs_changes" | "unknown"),
        _ => false,
    }
}

// A single provider conversation can span several projects. Match both
// before listing, reading or retiring a pending request on that endpoint.
pub(super) fn return_route(
    action: &Step,
    grant: &PairedGrant,
    endpoint: &Endpoint,
) -> Result<Option<String>, (u16, Value)> {
    Ok(match action {
        Step::AskTeammate {
            task,
            conversation,
            project,
            ..
        }
        | Step::PendingTeammateQuestions {
            task,
            conversation,
            project,
        }
        | Step::FinishTeammateQuestion {
            task,
            conversation,
            project,
            ..
        }
        | Step::CheckTeammate {
            task,
            conversation,
            project,
            ..
        } => {
            if !is_uuid(conversation)
                || !delivery::is_digest(project)
                || task.as_ref() == Some(conversation)
            {
                return Err(changed());
            }
            let original = hex::encode(Sha256::digest(
                json!([
                    "return-v2",
                    grant.grant_id,
                    endpoint.network,
                    project,
                    conversation
                ])
                .to_string(),
            ));
            Some(task_tag(&original, task.as_deref())?.unwrap_or(original))
        }
        _ => None,
    })
}

pub(super) fn answer(exchange: &Exchange, peer: &Introduction, text: &str) -> Reply {
    let kind = exchange.kind.as_deref().ok_or_else(changed)?;
    if kind == "collaborate" && peer.written_replies && valid_message(text) {
        return Ok(json!({"state":"answered", "request_id":exchange.request,
            "question":kind, "untrusted_message":text}));
    }
    let (answer, saved) = if kind == "status" {
        progress_reply(text).ok_or_else(changed)?
    } else if peer.task_coordination && decision(kind, text) {
        (text, None)
    } else {
        return Err(changed());
    };
    Ok(
        json!({"state":"answered", "request_id":exchange.request, "question":kind, "answer":answer, "saved_at":saved}),
    )
}

fn progress_reply(text: &str) -> Option<(&str, Option<String>)> {
    if status_value(text) {
        return Some((text, None));
    }
    let (value, stamp) = text.split_once('@')?;
    let saved = chrono::DateTime::from_timestamp(stamp.parse().ok()?, 0)?;
    status_value(value).then(|| (value, Some(saved.to_rfc3339())))
}

pub(super) struct Dispatch<'a> {
    pub(super) home: &'a Path,
    pub(super) owner: &'a Owner,
    pub(super) grant: &'a PairedGrant,
    pub(super) endpoint: &'a Endpoint,
    pub(super) peer: &'a Introduction,
    pub(super) handle: &'a str,
    pub(super) epoch: u64,
}

impl Dispatch<'_> {
    pub(super) fn save_note(
        &self,
        slot: String,
        expiry: &str,
        action: &Step,
    ) -> Result<(Endpoint, Value), (u16, Value)> {
        let Step::SetTeammateNote {
            task,
            local_task,
            text,
            ..
        } = action
        else {
            return Err(changed());
        };
        if !text.is_empty() && !status_value(text) {
            return Err((409, json!({"error":"peer_status_only"})));
        }
        if local_task.is_some() && task.is_none() {
            return Err(changed());
        }
        let mut updated = self.endpoint.clone();
        let binding = task_tag(&self.peer.link, task.as_deref())?
            .zip(task.clone())
            .map(|(tag, shared_key)| project_brief::Task {
                tag,
                shared_key,
                local_task: local_task.clone(),
            });
        let result = project_brief::set_peer_note(
            self.home,
            &mut updated.peer_notes,
            slot,
            binding,
            self.epoch,
            expiry,
            text,
        )?;
        Ok((updated, result))
    }

    pub(super) fn ask(
        &self,
        request: &str,
        text: &str,
        message: Option<&str>,
        task: Option<&str>,
        expiry: &str,
        origin: Option<String>,
    ) -> Reply {
        if text == "collaborate" {
            return self.write_question(request, message, task, expiry, origin);
        }
        if message.is_some() {
            return Err(changed());
        }
        if text == "invite_help" {
            let task = task.ok_or_else(changed)?;
            if task == request || task == self.handle || task == self.peer.link {
                return Err(changed());
            }
            let mut receipt = self.send(request, &format!("invite_help:{task}"), expiry, origin)?;
            receipt["task"] = json!(task);
            return Ok(receipt);
        }
        let tag = task_tag(&self.peer.link, task)?;
        if text != "status"
            && !(self.peer.task_coordination
                && tag.is_some()
                && matches!(text, "offer_help" | "request_help" | "request_review"))
        {
            return Err((409, json!({"error":"peer_question_unavailable"})));
        }
        let wire = tag.map_or_else(|| text.to_owned(), |tag| format!("{text}:{tag}"));
        self.send(request, &wire, expiry, origin)
    }

    pub(super) fn question<'a>(
        &self,
        state: &State,
        item: &'a ContextProposal,
        expiry: &str,
    ) -> Option<(&'a String, String)> {
        let sender = item.verified_source.as_ref()?;
        let delivery = item.relay_receipt.as_ref()?;
        let id = &delivery.message_id;
        let q = &item.package;
        if q.disclosure_class != "peer-question-v1"
            || sender.network_id != self.endpoint.network
            || sender.sender_key_id != self.peer.key_id
            || sender.relay_envelope_digest.is_none()
            || delivery.runtime_id != self.grant.runtime_id
            || delivery.received_epoch != Some(self.epoch)
            || !not_expired(&delivery.expires_at)
            || !is_uuid(id)
            || !is_uuid(&q.package_id)
            || q.expires_at != expiry
        {
            return None;
        }
        let (200, view) = context_workspace::preview_verified_context(state, &q.package_id) else {
            return None;
        };
        let [doc] = view["documents"].as_array()?.as_slice() else {
            return None;
        };
        let source = context_documents::workspace_source(&self.endpoint.network, &q.package_id);
        if doc["id"] != context_documents::document_id(&source, &self.peer.link)
            || view["ciphertext_digest"] != sender.ciphertext_digest
        {
            return None;
        }
        let text = doc["text"]
            .as_str()
            .filter(|s| !s.trim().is_empty() && s.len() <= 8192 && !s.contains('\0'))?;
        question_kind(text, self.peer)?;
        Some((id, text.to_owned()))
    }

    pub(super) fn send(
        &self,
        request: &str,
        text: &str,
        expiry: &str,
        conversation: Option<String>,
    ) -> Reply {
        let reply = conversation.is_none();
        let Self {
            home,
            owner,
            grant,
            endpoint,
            peer,
            handle,
            epoch,
        } = *self;
        if !is_uuid(request) || text.trim().is_empty() || text.len() > 8192 || text.contains('\0') {
            return Err(changed());
        }
        let digest = hex::encode(Sha256::digest(text.as_bytes()));
        let kind = if reply {
            None
        } else {
            Some(question_kind(text, peer).ok_or_else(changed)?.to_owned())
        };
        if let Some(done) = endpoint.completed.iter().find(|e| {
            e.request == request
                && e.conversation.is_none() == reply
                && e.epoch == epoch
                && not_expired(&e.expiry)
        }) {
            if done.handle != handle || done.conversation != conversation || done.digest != digest {
                return Err(changed());
            }
            return Ok(json!({"state":done.state,"request_id":request}));
        }
        let old = endpoint
            .exchanges
            .iter()
            .find(|e| e.request == request && e.reply == reply);
        let packet = if let Some(e) = old {
            if e.handle != handle
                || e.digest != digest
                || e.conversation != conversation
                || e.finished
            {
                return Err(changed());
            }
            e.packet.clone()
        } else {
            let (class, package, doc) = if reply {
                ("peer-answer-v1", format!("answer-{request}"), "answer")
            } else {
                (
                    "peer-question-v1",
                    delivery::message_uuid(&mut crate::encrypted_secret_store::random_bytes(16)),
                    peer.link.as_str(),
                )
            };
            let (200, mut out) = mls_lifecycle::encrypt(
                home,
                &json!({"network_id":endpoint.network,
            "context_documents":{"package_id":package,"recipient_key_id":peer.key_id,"disclosure_class":class,
                "expires_at":expiry,"documents":[{"id":doc,"text":text,"start_line":1}]}}),
            ) else {
                return Err(changed());
            };
            serde_json::from_value(out["envelope"].take()).map_err(|_| changed())?
        };
        owner.verify(home)?;
        unattended(home)?;
        {
            let _lock = read();
            let mut state = core::load(home);
            if Endpoint::current(&state, &profiles::scope(owner), grant)? != endpoint
                || packet.epoch != epoch
                || (reply
                    && !state.context_proposals.iter().any(|item| {
                        self.question(&state, item, expiry)
                            .is_some_and(|(id, _)| id == request)
                    }))
                || mls_lifecycle::restore_group(&state, &endpoint.network)?.current_epoch() != epoch
                || !not_expired(&packet.expires_at)
                || packet.recipient_key_id != peer.key_id
                || !state.context_proposals.iter().any(|p| {
                    p.package.package_id == handle
                        && p.state == "quarantined"
                        && not_expired(&p.package.expires_at)
                })
            {
                return Err(changed());
            }
            if old.is_none() {
                let active = state.inbox_endpoint.as_mut().ok_or_else(changed)?;
                active
                    .completed
                    .retain(|e| e.epoch == epoch && not_expired(&e.expiry));
                let entries = &mut active.exchanges;
                entries.retain(|e| e.packet.epoch == epoch && not_expired(&e.packet.expires_at));
                if entries
                    .iter()
                    .filter(|e| e.reply == reply && !e.finished)
                    .count()
                    >= 64
                    || active.completed.len() + entries.len() >= 2048
                {
                    return Err((409, json!({"error":"peer_queue_full"})));
                }
                entries.push(Exchange {
                    handle: handle.into(),
                    request: request.into(),
                    reply,
                    kind,
                    digest,
                    submitted: false,
                    conversation,
                    finished: false,
                    packet: packet.clone(),
                });
                audit_event(&mut state, "peer_message", &packet.message_id, "queued");
                core::save(home, &state).map_err(|_| changed())?;
            }
        }
        self.submit(&packet)
    }

    pub(super) fn submit(&self, packet: &AgentNetworkCiphertextEnvelopeV1) -> Reply {
        let Self {
            home,
            owner,
            grant,
            endpoint,
            peer,
            handle,
            epoch,
        } = *self;
        let scope = profiles::scope(owner);
        let effect = AgentNetworkHookEffectV1::Submit(AgentNetworkApprovalBindingV1 {
            schema_version: guard_contracts::AGENT_NETWORK_HOOK_SCHEMA_V1.into(),
            network_id: endpoint.network.clone(),
            recipient_key_id: peer.key_id.clone(),
            capability_digest: hex::encode(Sha256::digest(
                json!([grant.grant_id, handle, peer.link]).to_string(),
            )),
            content_class: "encrypted_peer_message".into(),
            policy_generation: owner_access::generation(home)?,
            effect_digest: hex::encode(Sha256::digest(
                json!(["cluster-peer-message-v1", scope, packet]).to_string(),
            )),
        });
        if guard_hook_core::review_agent_network_effect(&effect).decision != "allow" {
            return Err(changed());
        }
        owner.verify(home)?;
        let status = match membership_outbox::retained_ciphertext_receipt(home, grant, packet)? {
            Some(receipt) => receipt.state,
            None => ordered(home, || {
                owner.verify(home)?;
                unattended(home)?;
                {
                    let _lock = read();
                    let state = core::load(home);
                    let active = Endpoint::current(&state, &profiles::scope(owner), grant)?;
                    if active.network != endpoint.network
                        || !active
                            .teammate_access
                            .iter()
                            .any(|a| a.allowed && a.handle == handle)
                        || packet.network_id != active.network
                        || packet.sender_key_id != state.device_key_id
                        || packet.epoch != epoch
                        || packet.recipient_key_id != peer.key_id
                        || mls_lifecycle::restore_group(&state, &active.network)?.current_epoch()
                            != epoch
                        || !active
                            .exchanges
                            .iter()
                            .any(|e| !e.finished && e.handle == handle && e.packet == *packet)
                        || !state.context_proposals.iter().any(|p| {
                            p.package.package_id == handle
                                && p.state == "quarantined"
                                && not_expired(&p.package.expires_at)
                        })
                    {
                        return Err(changed());
                    }
                }
                membership_outbox::send_retained_ciphertext(home, grant, &peer.address, packet)?
                    .ok_or_else(changed)
            })?,
        };
        let _lock = read();
        let mut state = core::load(home);
        Endpoint::current(&state, &scope, grant)?;
        let active = state.inbox_endpoint.as_mut().ok_or_else(changed)?;
        let index = active
            .exchanges
            .iter()
            .position(|e| e.packet == *packet && e.handle == handle)
            .ok_or_else(changed)?;
        let entry = &mut active.exchanges[index];
        entry.submitted = true;
        let response = json!({"state":status,"request_id":entry.request});
        if entry.reply {
            active.complete_exchange(index, &status);
        }
        audit_event(&mut state, "peer_message", &packet.message_id, &status);
        core::save(home, &state).map_err(|_| changed())?;
        Ok(response)
    }
}
