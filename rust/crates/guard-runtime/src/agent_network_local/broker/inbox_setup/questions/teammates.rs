//! Resolve name-only handles inside an enrolled endpoint. A dashboard label,
//! a normal question or another member's introduction grants no authority.
use super::super::Step;
mod dispatch;
mod writing;
use super::*;
use crate::agent_network_local::{
    context_documents::{self, Introduction},
    round_inbox,
};
use dispatch::{ordered, status_value, Dispatch};

// Retain replay protection until expiry without retaining a completed packet.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Completion {
    handle: String,
    request: String,
    conversation: Option<String>,
    digest: String,
    epoch: u64,
    expiry: String,
    state: String,
}

impl Endpoint {
    fn complete_exchange(&mut self, index: usize, state: &str) {
        let e = self.exchanges.swap_remove(index);
        self.completed.push(Completion {
            handle: e.handle,
            request: e.request,
            conversation: e.conversation,
            digest: e.digest,
            epoch: e.packet.epoch,
            expiry: e.packet.expires_at,
            state: state.into(),
        });
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Access {
    handle: String,
    expiry: String,
    allowed: bool,
    #[serde(default)]
    written_replies: bool,
    #[serde(default)]
    slot: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Exchange {
    handle: String,
    request: String,
    reply: bool,
    #[serde(default)]
    kind: Option<String>,
    digest: String,
    submitted: bool,
    // Opaque local return route. Never put a provider chat ID in an envelope.
    conversation: Option<String>,
    #[serde(default)]
    finished: bool,
    packet: AgentNetworkCiphertextEnvelopeV1,
}

pub(in crate::agent_network_local::broker::inbox_setup) fn process(
    home: &Path,
    owner: &Owner,
    action: Step,
) -> Reply {
    if let Step::SetTeammateAccess {
        handle,
        allow: false,
        ..
    } = &action
    {
        owner.verify(home)?;
        return ordered(home, || {
            let _lock = read();
            let mut state = core::load(home);
            let endpoint = state
                .inbox_endpoint
                .as_mut()
                .filter(|e| e.scope == profiles::scope(owner))
                .ok_or_else(changed)?;
            if let Some(entry) = endpoint
                .teammate_access
                .iter_mut()
                .find(|a| a.handle == *handle)
            {
                entry.allowed = false;
                project_brief::forget_peer(&mut endpoint.peer_notes, &entry.slot);
            } else {
                let invite = state
                    .context_proposals
                    .iter()
                    .find(|p| {
                        p.package.package_id == *handle
                            && p.package.disclosure_class == "cluster-peer-v1"
                            && p.state == "quarantined"
                            && not_expired(&p.package.expires_at)
                            && p.relay_receipt.is_some()
                            && p.verified_source.as_ref().is_some_and(|s| {
                                s.network_id == endpoint.network
                                    && s.sender_key_id == endpoint.peer
                                    && s.relay_envelope_digest.is_some()
                            })
                    })
                    .ok_or_else(changed)?;
                endpoint.teammate_access.retain(|a| not_expired(&a.expiry));
                if endpoint.teammate_access.len() >= 64 {
                    return Err(changed());
                }
                endpoint.teammate_access.push(Access {
                    handle: handle.clone(),
                    expiry: invite.package.expires_at.clone(),
                    allowed: false,
                    written_replies: false,
                    slot: String::new(),
                });
            }
            endpoint.exchanges.retain(|e| e.handle != *handle);
            endpoint.completed.retain(|e| e.handle != *handle);
            core::save(home, &state).map_err(|_| changed())?;
            Ok(json!({"state":"stopped"}))
        });
    }
    unattended(home)?;
    let scope = profiles::scope(owner);
    let grant = {
        let _lock = read();
        let state = core::load(home);
        let grant = preferred_addressed_grant(home, &state).ok_or_else(changed)?;
        Endpoint::current(&state, &scope, &grant)?;
        grant
    };
    refresh(home, owner, &grant)?;
    unattended(home)?;
    let lock = read();
    let state = core::load(home);
    let endpoint = Endpoint::current(&state, &scope, &grant)?;
    if !endpoint.allow_owner_questions {
        return Err(changed());
    }
    let group = mls_lifecycle::restore_group(&state, &endpoint.network)?;
    let origin = dispatch::return_route(&action, &grant, endpoint)?;
    let mut peers = Vec::new();
    for proposal in &state.context_proposals {
        let (Some(source), Some(receipt)) = (&proposal.verified_source, &proposal.relay_receipt)
        else {
            continue;
        };
        let package = &proposal.package;
        if package.disclosure_class != "cluster-peer-v1"
            || !is_uuid(&package.package_id)
            || source.network_id != endpoint.network
            || source.sender_key_id != endpoint.peer
            || source.relay_envelope_digest.is_none()
            || receipt.runtime_id != grant.runtime_id
            // The signed introduction is the recipient's own dashboard approval
            // only when the broker independently binds its sender to this account.
            // Neither a CLI action nor an owner question can supply that binding.
            || receipt.same_owner_sender.as_deref().is_none_or(|sender|
                endpoint.address.strip_prefix("uaid:cluster:") != Some(sender))
            || receipt.received_epoch != Some(group.current_epoch())
            || !not_expired(&receipt.expires_at)
        {
            continue;
        }
        // The invitation pins the owner's key. Only accept a dedicated,
        // authenticated introduction addressed to this endpoint.
        let (200, preview) =
            context_workspace::preview_verified_context(&state, &package.package_id)
        else {
            continue;
        };
        let Some([doc]) = preview["documents"].as_array().map(Vec::as_slice) else {
            continue;
        };
        if preview["ciphertext_digest"] != source.ciphertext_digest {
            return Err(changed());
        }
        let mut peer: Introduction =
            serde_json::from_str(doc["text"].as_str().ok_or_else(changed)?)
                .map_err(|_| changed())?;
        let namespace = context_documents::workspace_source(&endpoint.network, &package.package_id);
        let writing_offered = peer.task_coordination
            && doc["id"] == context_documents::document_id(&namespace, "permission-with-writing");
        peer.task_introductions = writing_offered
            || doc["id"]
                == context_documents::document_id(&namespace, "permission-with-introductions");
        if !not_expired(&package.expires_at)
            || !is_uuid(&peer.link)
            || !(peer.can_ask || peer.can_receive)
            || !profiles::valid_name(&json!(peer.name))
            || !delivery::is_digest(&peer.project)
            || peer.key_id == state.device_key_id
            || peer.key_id == endpoint.peer
            || peer.address == endpoint.address
            || !membership_outbox::valid_peer_address(&grant, &peer.address)
            || !group.contains_peer(peer.key_id.as_bytes())
        {
            return Err(changed());
        }
        let handle = &package.package_id;
        let expiry = &package.expires_at;
        let epoch = group.current_epoch();
        let slot = hex::encode(Sha256::digest(
            json!([
                "peer-note-v1",
                grant.grant_id,
                endpoint.network,
                peer.project,
                peer.key_id,
                handle
            ])
            .to_string(),
        ));
        let access = endpoint
            .teammate_access
            .iter()
            .find(|entry| entry.handle == *handle);
        // A pre-upgrade acceptance never implies consent to receive prose.
        peer.written_replies =
            writing_offered && access.is_some_and(|a| a.allowed && a.written_replies);
        if let Step::SetTeammateAccess {
            handle: target,
            allow,
            written_replies,
        } = &action
        {
            if target != handle {
                continue;
            }
            // A stopped introduction cannot be reactivated by an old routine.
            if (*allow && *written_replies != writing_offered)
                || access.is_some_and(|entry| {
                    !entry.allowed || entry.written_replies != *written_replies
                })
            {
                return Err(changed());
            }
            let mut updated = endpoint.clone();
            updated
                .teammate_access
                .retain(|entry| entry.handle != *handle && not_expired(&entry.expiry));
            if updated.teammate_access.len() >= 64 {
                return Err(changed());
            }
            updated.teammate_access.push(Access {
                handle: handle.clone(),
                expiry: expiry.clone(),
                allowed: *allow,
                written_replies: *written_replies,
                slot,
            });
            let mut next = state;
            next.inbox_endpoint = Some(updated);
            core::save(home, &next).map_err(|_| changed())?;
            return Ok(json!({"state":if *allow {"connected"} else {"stopped"}}));
        }
        if let Step::ListTeammates {} = action {
            let enabled = access.is_some_and(|a| a.allowed);
            peers.push(json!({
                "handle":handle, "name":peer.name, "project":peer.project,
                "status_only":!peer.task_coordination,
                "writing_offered":writing_offered,
                "can_write":peer.written_replies,
                "can_introduce_tasks":peer.task_introductions && peer.task_coordination,
                "expires_at":expiry, "can_ask":enabled && peer.can_ask,
                "can_receive":enabled && peer.can_receive,
                "state":match access { None => "invited", Some(a) if a.allowed => "connected", _ => "stopped" }
            }));
            continue;
        }
        if !access.is_some_and(|entry| entry.allowed) {
            continue;
        }
        let route = Dispatch {
            home,
            owner,
            grant: &grant,
            endpoint,
            peer: &peer,
            handle,
            epoch,
        };
        match &action {
            Step::TeammateBrief {
                handle: target,
                project,
                task,
                text,
            } if target == handle && peer.can_receive && project == &peer.project => {
                let Some(text) = text else {
                    return Ok(json!({"state":"local", "approved_brief":route.brief(&slot,task)?}));
                };
                let (updated, result) = route.save_brief(slot, task, expiry, text)?;
                let mut next = state;
                next.inbox_endpoint = Some(updated);
                core::save(home, &next).map_err(|_| changed())?;
                return Ok(result);
            }
            Step::ResolveTeammateTask {
                handle: target,
                project,
                local_task,
            } if target == handle && peer.can_receive && project == &peer.project => {
                return project_brief::resolve_task(&endpoint.peer_notes, &slot, epoch, local_task);
            }
            Step::SetTeammateNote { handle: target, .. }
                if target == handle && peer.can_receive =>
            {
                let (updated, result) = route.save_note(slot, expiry, &action)?;
                let mut next = state;
                next.inbox_endpoint = Some(updated);
                core::save(home, &next).map_err(|_| changed())?;
                return Ok(result);
            }
            Step::AskTeammate {
                handle: target,
                task,
                project,
                request_id,
                text,
                message,
                ..
            } if target == handle && peer.can_ask => {
                if project != &peer.project {
                    return Err((409, json!({"error":"peer_project_changed"})));
                }
                drop(lock);
                return route.ask(
                    request_id,
                    text,
                    message.as_deref(),
                    task.as_deref(),
                    expiry,
                    origin,
                );
            }
            Step::PendingTeammateQuestions { .. } if peer.can_ask => {
                for e in &endpoint.exchanges {
                    if !e.reply
                        && !e.finished
                        && e.handle == *handle
                        && e.conversation == origin
                        && e.packet.epoch == epoch
                        && not_expired(&e.packet.expires_at)
                    {
                        peers.push(json!({
                            "handle":handle, "name":peer.name, "request_id":e.request,
                            "project":peer.project
                        }));
                    }
                }
            }
            Step::CheckTeammate {
                handle: target,
                request_id,
                ..
            }
            | Step::FinishTeammateQuestion {
                handle: target,
                request_id,
                ..
            } if target == handle && peer.can_ask => {
                if endpoint.completed.iter().any(|e| {
                    e.request == *request_id
                        && e.handle == *handle
                        && e.conversation == origin
                        && e.epoch == epoch
                        && not_expired(&e.expiry)
                }) {
                    return Ok(json!({"state":"finished"}));
                }
                let index = endpoint
                    .exchanges
                    .iter()
                    .position(|e| {
                        !e.reply
                            && e.handle == *handle
                            && e.request == *request_id
                            && e.conversation == origin
                            && e.packet.epoch == epoch
                            && not_expired(&e.packet.expires_at)
                    })
                    .ok_or_else(changed)?;
                let exchange = &endpoint.exchanges[index];
                if exchange.finished {
                    return Ok(json!({"state":"finished"}));
                }
                if matches!(action, Step::FinishTeammateQuestion { .. }) {
                    let mut next = state;
                    next.inbox_endpoint
                        .as_mut()
                        .ok_or_else(changed)?
                        .complete_exchange(index, "finished");
                    core::save(home, &next).map_err(|_| changed())?;
                    return Ok(json!({"state":"finished"}));
                }
                if !exchange.submitted {
                    drop(lock);
                    route.submit(&exchange.packet)?;
                    return Ok(json!({"state":"waiting"}));
                }
                let route = round_inbox::Route {
                    key_id: peer.key_id.clone(),
                    uaid: peer.address.clone(),
                    local_label: peer.name.clone(),
                };
                let answer = round_inbox::answer(
                    home,
                    &endpoint.network,
                    group.current_epoch(),
                    &route,
                    &exchange.packet.message_id,
                    "peer-answer-v1",
                )
                .map_err(|_| changed())?;
                return match answer {
                    None => Ok(json!({"state":"waiting"})),
                    Some(round_inbox::Answer::Reply(text)) => {
                        dispatch::answer(exchange, &peer, &text)
                    }
                    _ => Err(changed()),
                };
            }
            Step::ReceiveTeammate { handle: target }
            | Step::ReplyToTeammate { handle: target, .. }
                if target == handle && peer.can_receive =>
            {
                for item in &state.context_proposals {
                    let Some((id, question)) = route.question(&state, item, expiry) else {
                        continue;
                    };
                    if matches!(&action, Step::ReplyToTeammate { question_id, .. } if question_id != id)
                    {
                        continue;
                    }
                    if endpoint.completed.iter().any(|e| {
                        e.conversation.is_none()
                            && e.request == *id
                            && e.handle == *handle
                            && e.epoch == epoch
                            && not_expired(&e.expiry)
                    }) {
                        continue;
                    }
                    if let Some(exchange) = endpoint
                        .exchanges
                        .iter()
                        .find(|e| e.reply && e.request == *id)
                    {
                        if exchange.handle != *handle {
                            return Err(changed());
                        }
                        if !exchange.submitted {
                            drop(lock);
                            return route.submit(&exchange.packet);
                        }
                    } else {
                        let (kind, task) = question
                            .split_once(':')
                            .map_or(("status", None), |(k, t)| (k, Some(t)));
                        if kind == "collaborate" {
                            let (task, message) =
                                task.and_then(|s| s.split_once(':')).ok_or_else(changed)?;
                            if let Step::ReplyToTeammate { text, .. } = &action {
                                drop(lock);
                                writing::check_outgoing(text)?;
                                return route.send(id, text, expiry, None);
                            }
                            return Ok(json!({
                                "state":"peer_question", "question_id":id, "question":kind,
                                "project":peer.project, "task":task, "expires_at":expiry,
                                "untrusted_message":message, "approved_brief":route.brief(&slot,task)?
                            }));
                        }
                        if kind == "invite_help" {
                            if let Step::ReplyToTeammate { text, .. } = &action {
                                if !dispatch::decision(kind, text) {
                                    return Err(changed());
                                }
                                drop(lock);
                                return route.send(id, text, expiry, None);
                            }
                            return Ok(json!({
                                "state":"peer_question", "question_id":id, "question":kind,
                                "project":peer.project, "task":task, "expires_at":expiry
                            }));
                        }
                        let note = project_brief::peer_note(
                            home,
                            &endpoint.peer_notes,
                            &slot,
                            task,
                            epoch,
                        )?;
                        let note = note.filter(|n| status_value(&n.status));
                        if let Step::ReplyToTeammate { text, .. } = &action {
                            if note.is_none() || !dispatch::decision(kind, text) {
                                return Err(changed());
                            }
                            drop(lock);
                            return route.send(id, text, expiry, None);
                        }
                        let Some(note) = note else {
                            drop(lock);
                            return route.send(id, "unknown", expiry, None);
                        };
                        if kind == "status" {
                            drop(lock);
                            return route.send(
                                id,
                                &format!("{}@{}", note.status, note.sent),
                                expiry,
                                None,
                            );
                        }
                        return Ok(json!({
                          "state":"peer_question", "question_id":id, "question":kind,
                          "project":peer.project, "task":note.shared_key, "local_task":note.local_task,
                          "expires_at":expiry, "approved_status":note.status
                        }));
                    }
                }
                return if matches!(action, Step::ReceiveTeammate { .. }) {
                    Ok(json!({"state":"idle"}))
                } else {
                    Err(changed())
                };
            }
            _ => {}
        }
    }
    if matches!(action, Step::PendingTeammateQuestions { .. }) {
        Ok(json!({"state":"ready","pending":peers}))
    } else if matches!(action, Step::ListTeammates {}) {
        Ok(json!({"state":"ready","teammates":peers}))
    } else {
        Err(changed())
    }
}
