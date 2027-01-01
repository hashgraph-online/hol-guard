//! Resolve name-only handles inside an enrolled endpoint. A dashboard label,
//! a normal question or another member's introduction grants no authority.
use super::super::Step;
mod dispatch;
use super::*;
use crate::agent_network_local::{
    context_documents::{self, Introduction},
    round_inbox,
};
use dispatch::Dispatch;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Access {
    handle: String,
    expiry: String,
    allowed: bool,
    #[serde(default)]
    slot: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Exchange {
    handle: String,
    request: String,
    reply: bool,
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
    } = &action
    {
        owner.verify(home)?;
        let _lock = read();
        let mut state = core::load(home);
        let endpoint = state
            .inbox_endpoint
            .as_mut()
            .filter(|e| e.scope == profiles::scope(owner))
            .ok_or_else(changed)?;
        let entry = endpoint
            .teammate_access
            .iter_mut()
            .find(|a| a.handle == *handle)
            .ok_or_else(changed)?;
        entry.allowed = false;
        endpoint.exchanges.retain(|e| e.handle != *handle);
        project_brief::forget_peer(&mut endpoint.peer_notes, &entry.slot);
        core::save(home, &state).map_err(|_| changed())?;
        return Ok(json!({"state":"stopped"}));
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
    let origin = match &action {
        Step::AskTeammate { conversation, .. }
        | Step::PendingTeammateQuestions { conversation }
        | Step::FinishTeammateQuestion { conversation, .. }
        | Step::CheckTeammate { conversation, .. } => {
            if !is_uuid(conversation) {
                return Err(changed());
            }
            Some(hex::encode(Sha256::digest(
                json!(["return-v1", grant.grant_id, endpoint.network, conversation]).to_string(),
            )))
        }
        _ => None,
    };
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
        let peer: Introduction = serde_json::from_str(doc["text"].as_str().ok_or_else(changed)?)
            .map_err(|_| changed())?;
        if !not_expired(&package.expires_at)
            || !is_uuid(&peer.link)
            || !(peer.can_ask || peer.can_receive)
            || !profiles::valid_name(&json!(peer.name))
            || !profiles::valid_name(&json!(peer.project))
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
        if let Step::SetTeammateAccess {
            handle: target,
            allow,
        } = &action
        {
            if target != handle {
                continue;
            }
            // A stopped introduction cannot be reactivated by an old routine.
            if *allow && access.is_some_and(|entry| !entry.allowed) {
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
            Step::SetTeammateNote {
                handle: target,
                text,
            } if target == handle && peer.can_receive => {
                let mut updated = endpoint.clone();
                let result = project_brief::set_peer_note(
                    home,
                    &mut updated.peer_notes,
                    slot,
                    epoch,
                    expiry,
                    text,
                )?;
                let mut next = state;
                next.inbox_endpoint = Some(updated);
                core::save(home, &next).map_err(|_| changed())?;
                return Ok(result);
            }
            Step::AskTeammate {
                handle: target,
                request_id,
                text,
                ..
            } if target == handle && peer.can_ask => {
                drop(lock);
                return route.send(request_id, text, expiry, origin);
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
                        peers
                            .push(json!({"handle":handle,"name":peer.name,"request_id":e.request}));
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
                    let entries = &mut next.inbox_endpoint.as_mut().ok_or_else(changed)?.exchanges;
                    entries[index].finished = true;
                    core::save(home, &next).map_err(|_| changed())?;
                    return Ok(json!({"state":"finished"}));
                }
                if !exchange.submitted {
                    drop(lock);
                    route.submit(&exchange.packet)?;
                    return Ok(json!({"state":"waiting"}));
                }
                let route = round_inbox::Route {
                    key_id: peer.key_id,
                    uaid: peer.address,
                    local_label: peer.name,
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
                    Some(round_inbox::Answer::Reply(text)) => Ok(json!({
                        "state":"answered", "request_id":request_id, "answer":text
                    })),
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
                    if let Step::ReplyToTeammate {
                        question_id, text, ..
                    } = &action
                    {
                        if question_id != id {
                            continue;
                        }
                        drop(lock);
                        return route.send(id, text, expiry, None);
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
                        let note =
                            project_brief::peer_note(home, &endpoint.peer_notes, &slot, epoch)?;
                        return Ok(json!({
                          "state":"peer_question", "question_id":id, "question":question,
                          "expires_at":expiry, "approved_note":note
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
