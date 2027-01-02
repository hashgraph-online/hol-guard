use super::*;

// Retain replay protection until expiry without retaining a completed packet.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::agent_network_local::broker::inbox_setup::questions) struct Completion {
    pub(super) handle: String,
    pub(super) request: String,
    pub(super) conversation: Option<String>,
    pub(super) digest: String,
    pub(super) epoch: u64,
    pub(super) expiry: String,
    pub(super) state: String,
}

impl Endpoint {
    pub(super) fn complete_exchange(&mut self, index: usize, state: &str) {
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
pub(in crate::agent_network_local::broker::inbox_setup::questions) struct Access {
    pub(super) handle: String,
    pub(super) expiry: String,
    pub(super) allowed: bool,
    #[serde(default)]
    pub(super) written_replies: bool,
    #[serde(default)]
    pub(super) slot: String,
    #[serde(default)]
    pub(super) project: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::agent_network_local::broker::inbox_setup::questions) struct Exchange {
    pub(super) handle: String,
    pub(super) request: String,
    pub(super) reply: bool,
    #[serde(default)]
    pub(super) kind: Option<String>,
    pub(super) digest: String,
    pub(super) submitted: bool,
    // Opaque local return route. Never put a provider chat ID in an envelope.
    pub(super) conversation: Option<String>,
    #[serde(default)]
    pub(super) finished: bool,
    pub(super) packet: AgentNetworkCiphertextEnvelopeV1,
}

impl Dispatch<'_> {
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
            None => access::ordered(home, || {
                owner.verify(home)?;
                unattended(home)?;
                {
                    let _lock = read();
                    let state = core::load(home);
                    let active = Endpoint::current(&state, &profiles::scope(owner), grant)?;
                    let access = active
                        .teammate_access
                        .iter()
                        .find(|a| a.allowed && a.handle == handle)
                        .ok_or_else(changed)?;
                    let queued = active
                        .exchanges
                        .iter()
                        .find(|e| !e.finished && e.handle == handle && e.packet == *packet)
                        .ok_or_else(changed)?;
                    if let Some(task) = queued.kind.as_deref().filter(|_| queued.reply) {
                        let current = Dispatch {
                            endpoint: active,
                            ..*self
                        };
                        let value = current.fact(&access.slot, task);
                        if !access.written_replies
                            || queued.digest != hex::encode(Sha256::digest(value.as_bytes()))
                        {
                            return Err(changed());
                        }
                    }
                    if active.network != endpoint.network
                        || packet.network_id != active.network
                        || packet.sender_key_id != state.device_key_id
                        || packet.epoch != epoch
                        || packet.recipient_key_id != peer.key_id
                        || mls_lifecycle::restore_group(&state, &active.network)?.current_epoch()
                            != epoch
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
        if entry.reply || matches!(entry.kind.as_deref(), Some(writing::READY | review::REVIEW)) {
            active.complete_exchange(index, &status);
        }
        audit_event(&mut state, "peer_message", &packet.message_id, &status);
        core::save(home, &state).map_err(|_| changed())?;
        Ok(response)
    }
}
