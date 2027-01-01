//! Journal each outgoing question or reply before transport and reuse its packet on retry.
use super::*;

// A single provider conversation can span several projects. Match both
// before listing, reading or retiring a pending request on that endpoint.
pub(super) fn return_route(
    action: &Step,
    grant: &PairedGrant,
    endpoint: &Endpoint,
) -> Result<Option<String>, (u16, Value)> {
    Ok(match action {
        Step::AskTeammate {
            conversation,
            project,
            ..
        }
        | Step::PendingTeammateQuestions {
            conversation,
            project,
        }
        | Step::FinishTeammateQuestion {
            conversation,
            project,
            ..
        }
        | Step::CheckTeammate {
            conversation,
            project,
            ..
        } => {
            if !is_uuid(conversation) || !delivery::is_digest(project) {
                return Err(changed());
            }
            Some(hex::encode(Sha256::digest(
                json!([
                    "return-v2",
                    grant.grant_id,
                    endpoint.network,
                    project,
                    conversation
                ])
                .to_string(),
            )))
        }
        _ => None,
    })
}

// Return only known values and a parsed timestamp, never the peer's raw text.
pub(super) fn progress_reply(text: &str) -> Option<(&str, Option<String>)> {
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
        if !self.peer.isolated_chat && text != "status" {
            return None;
        }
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
        if !peer.isolated_chat
            && !(if reply {
                progress_reply(text).is_some()
            } else {
                text == "status"
            })
        {
            return Err((409, json!({"error":"peer_status_only"})));
        }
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
