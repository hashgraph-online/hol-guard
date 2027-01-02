//! Resolve name-only handles inside an enrolled endpoint. A dashboard label,
//! a normal question or another member's introduction grants no authority.
use super::super::Step;
mod access;
mod dispatch;
mod writing;
use super::*;
use crate::agent_network_local::{
    context_documents::{self, Introduction},
    round_inbox,
};
use dispatch::{status_value, Dispatch};

mod journal;
pub(super) use journal::{Access, Completion, Exchange};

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
        return access::stop(home, owner, handle);
    }
    if let Step::TeammateBrief {
        handle,
        project,
        task,
        text: Some(text),
    } = &action
    {
        if text.is_empty() {
            return access::forget(home, owner, handle, project, task);
        }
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
        let Some([doc, extra @ ..]) = preview["documents"].as_array().map(Vec::as_slice) else {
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
        if !writing::bind_pair(
            &mut peer,
            writing_offered,
            extra,
            &namespace,
            &package.package_id,
        ) {
            continue;
        }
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
        let writing_accepted = peer.written_replies;
        let route = Dispatch {
            home,
            owner,
            grant: &grant,
            endpoint,
            peer: &peer,
            handle,
            epoch,
        };
        if let Step::SetTeammateAccess {
            handle: target,
            written_replies,
            ..
        } = &action
        {
            if target != handle {
                continue;
            }
            if (*written_replies && !writing_offered)
                || access.is_some_and(|a| !a.allowed || (a.written_replies && !*written_replies))
            {
                return Err(changed());
            }
            let mut next = state.clone();
            next.inbox_endpoint = Some(route.accept(slot, expiry, *written_replies)?);
            core::save(home, &next).map_err(|_| changed())?;
            drop(lock);
            if *written_replies {
                peer.written_replies = true;
                let route = Dispatch {
                    home,
                    owner,
                    grant: &grant,
                    endpoint: next.inbox_endpoint.as_ref().ok_or_else(changed)?,
                    peer: &peer,
                    handle,
                    epoch,
                };
                route.send(handle, writing::READY, expiry, Some(writing::READY.into()))?;
            }
            return Ok(json!({"state":"connected"}));
        }
        let announced = writing_accepted && route.announced();
        peer.written_replies = announced
            && state.context_proposals.iter().any(|item| {
                route
                    .question(&state, item, expiry)
                    .is_some_and(|(_, text)| text == writing::READY)
            });
        if let Step::ListTeammates {} = action {
            let enabled = access.is_some_and(|a| a.allowed);
            peers.push(json!({
                "handle":handle, "name":peer.name, "project":peer.project,
                "status_only":!peer.task_coordination,
                "writing_offered":writing_offered,
                "writing_accepted":writing_accepted, "writing_announced":announced,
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
                    if question == writing::READY
                        || matches!(&action, Step::ReplyToTeammate { question_id, .. } if question_id != id)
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
                            if let Step::ReplyToTeammate { text, .. } = &action {
                                if exchange.digest != hex::encode(Sha256::digest(text.as_bytes())) {
                                    return Err(changed());
                                }
                            }
                            drop(lock);
                            return route.submit(&exchange.packet);
                        }
                    } else {
                        let (kind, task) = question
                            .split_once(':')
                            .map_or(("status", None), |(k, t)| (k, Some(t)));
                        if kind == "task_fact" {
                            if !matches!(action, Step::ReceiveTeammate { .. }) {
                                return Err(changed());
                            }
                            let fact = route.fact(&slot, task.ok_or_else(changed)?);
                            drop(lock);
                            return route.send(id, &fact, expiry, None);
                        }
                        if kind == "collaborate" {
                            let (task, message) =
                                task.and_then(|s| s.split_once(':')).ok_or_else(changed)?;
                            if let Step::ReplyToTeammate { text, .. } = &action {
                                drop(lock);
                                writing::check_outgoing(text)?;
                                return route.send(id, text, expiry, None);
                            }
                            let Ok(brief) = route.brief(&slot, task) else {
                                drop(lock);
                                return route.send(id, "declined", expiry, None);
                            };
                            return Ok(json!({
                                "state":"peer_question", "question_id":id, "question":kind,
                                "project":peer.project, "task":task, "expires_at":expiry,
                                "untrusted_message":message, "approved_brief":brief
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
