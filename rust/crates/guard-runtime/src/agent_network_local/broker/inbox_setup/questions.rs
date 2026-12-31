//! A scheduled recipient can only read explicit questions from the signed
//! invitation route. Each question permits one encrypted return to that route.
//! No local project, general message send, or execution permission is implied.
use super::*;
use crate::agent_network_local::{
    context, context_workspace,
    delivery::{self, audit_event},
};
use guard_contracts::{AgentNetworkApprovalBindingV1, AgentNetworkHookEffectV1};
use membership::InboxLane;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Endpoint {
    scope: String,
    network: String,
    peer: String,
    address: String,
    local: String,
    answered: Vec<String>,
    pending: Option<(String, AgentNetworkCiphertextEnvelopeV1)>,
}

fn changed() -> (u16, Value) {
    (409, json!({"error":"inbox_question_changed"}))
}

fn unattended(home: &Path) -> Result<(), (u16, Value)> {
    let config = crate::approval_gate_settings::public_config_locked(home, None);
    if config.enabled || config.fail_closed {
        return Err((403, json!({"error":"inbox_manual_review_required"})));
    }
    Ok(())
}

impl Endpoint {
    pub(in crate::agent_network_local) fn new(
        scope: &str,
        network: &str,
        peer: String,
        address: String,
        local: String,
    ) -> Self {
        Self {
            scope: scope.into(),
            network: network.into(),
            peer,
            address,
            local,
            answered: vec![],
            pending: None,
        }
    }

    fn current<'a>(
        state: &'a State,
        scope: &str,
        grant: &PairedGrant,
    ) -> Result<&'a Self, (u16, Value)> {
        let endpoint = state.inbox_endpoint.as_ref().ok_or_else(changed)?;
        let route = state
            .networks
            .iter()
            .find(|n| n.network_id == endpoint.network)
            .and_then(|n| n.membership_routing.as_ref())
            .and_then(|r| r.context_address(&endpoint.peer));
        if endpoint.scope != scope
            || grant.relay_uaid.as_ref() != Some(&endpoint.local)
            || route != Some((&grant.runtime_id, &endpoint.address))
            || !mls_lifecycle::active_member(state, &endpoint.network)
        {
            return Err(changed());
        }
        Ok(endpoint)
    }

    fn question(&self, state: &State, runtime: &str) -> Option<(String, String, Value)> {
        state.context_proposals.iter().find_map(|p| {
            let source = p.verified_source.as_ref()?;
            let receipt = p.relay_receipt.as_ref()?;
            let package = &p.package;
            if source.network_id != self.network
                || source.sender_key_id != self.peer
                || receipt.runtime_id != runtime
                || p.state != "quarantined"
                || package.disclosure_class != "question-v1"
                || !is_uuid(&package.package_id)
                || self.answered.contains(&receipt.message_id)
                || !context::context_is_current(package, chrono::Utc::now())
            {
                return None;
            }
            let (200, mut preview) =
                context_workspace::preview_verified_context(state, &package.package_id)
            else {
                return None;
            };
            if preview["ciphertext_digest"] != source.ciphertext_digest
                || preview["documents"].as_array()?.len() != 1
            {
                return None;
            }
            Some((
                receipt.message_id.clone(),
                package.expires_at.clone(),
                preview["documents"][0]["text"].take(),
            ))
        })
    }
}

fn read() -> std::sync::MutexGuard<'static, ()> {
    NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn process(home: &Path, owner: &Owner, answer: Option<(String, String)>) -> Reply {
    unattended(home)?;
    let scope = profiles::scope(owner);
    let grant = {
        let _lock = read();
        let state = core::load(home);
        let grant = preferred_addressed_grant(home, &state).ok_or_else(changed)?;
        Endpoint::current(&state, &scope, &grant)?;
        grant
    };
    // Check revocation and apply membership changes before disclosing anything.
    for lane in [InboxLane::Membership, InboxLane::Context] {
        for page in 1..=64 {
            let result = membership::poll(home, &json!({"runtime_id":grant.runtime_id}), lane)?;
            let count = |field: &str| result[field].as_u64().unwrap_or_default();
            if count("acknowledged") + count("deferred")
                < agent_network_transport::MEMBERSHIP_INBOX_LIMIT as u64
            {
                break;
            }
            if page == 64 {
                return Err((503, json!({"error":"inbox_scan_incomplete"})));
            }
        }
    }
    owner.verify(home)?;
    let (id, expiry, text, endpoint) = {
        let _lock = read();
        let state = core::load(home);
        let endpoint = Endpoint::current(&state, &scope, &grant)?;
        let Some((id, expiry, text)) = endpoint.question(&state, &grant.runtime_id) else {
            return if answer.is_none() {
                Ok(json!({"state":"idle"}))
            } else {
                Err(changed())
            };
        };
        (id, expiry, text, endpoint.clone())
    };
    if answer.as_ref().is_some_and(|(expected, _)| expected != &id) {
        return Err(changed());
    }
    if let Some((pending, _)) = &endpoint.pending {
        if pending == &id {
            return submit(home, owner, &grant, &endpoint);
        }
    }
    let Some((_, reply)) = answer else {
        return Ok(json!({"state":"question","question_id":id,"text":text,"expires_at":expiry}));
    };
    if reply.len() > 4096 || reply.trim().is_empty() {
        return Err(changed());
    }
    let (200, mut packet) = mls_lifecycle::encrypt(
        home,
        &json!({
            "network_id": endpoint.network,
            "context_documents":{"package_id":format!("answer-{id}"), "disclosure_class":"answer-v1",
                "recipient_key_id":endpoint.peer,"expires_at":expiry,
                "documents":[{"id":"answer","text":reply,"start_line":1}]}
        }),
    ) else {
        return Err((409, json!({"error":"inbox_answer_unavailable"})));
    };
    let envelope = serde_json::from_value(packet["envelope"].take()).map_err(|_| changed())?;
    let mut queued = endpoint.clone();
    queued.pending = Some((id.clone(), envelope));
    {
        let _lock = read();
        let mut state = core::load(home);
        if Endpoint::current(&state, &scope, &grant)? != &endpoint {
            return Err(changed());
        }
        state.inbox_endpoint = Some(queued.clone());
        audit_event(&mut state, "inbox_answer", &id, "queued");
        core::save(home, &state).map_err(|_| changed())?;
    }
    submit(home, owner, &grant, &queued)
}

fn submit(home: &Path, owner: &Owner, grant: &PairedGrant, endpoint: &Endpoint) -> Reply {
    let (id, packet) = endpoint.pending.as_ref().ok_or_else(changed)?;
    let scope = profiles::scope(owner);
    let effect = AgentNetworkHookEffectV1::Submit(AgentNetworkApprovalBindingV1 {
        schema_version: guard_contracts::AGENT_NETWORK_HOOK_SCHEMA_V1.into(),
        network_id: endpoint.network.clone(),
        recipient_key_id: endpoint.peer.clone(),
        capability_digest: hex::encode(Sha256::digest(grant.grant_id.as_bytes())),
        content_class: "encrypted_answer".into(),
        policy_generation: owner_access::generation(home)?,
        effect_digest: hex::encode(Sha256::digest(
            json!(["cluster-answer-v1", scope, id, packet]).to_string(),
        )),
    });
    if guard_hook_core::review_agent_network_effect(&effect).decision != "allow" {
        return Err(changed());
    }
    owner.verify(home)?;
    {
        let _lock = read();
        let state = core::load(home);
        let group = mls_lifecycle::restore_group(&state, &endpoint.network)?;
        if Endpoint::current(&state, &scope, grant)? != endpoint
            || endpoint
                .question(&state, &grant.runtime_id)
                .is_none_or(|q| q.0 != *id)
            || packet.epoch != group.current_epoch()
            || packet.recipient_key_id != endpoint.peer
            || packet.sender_key_id != state.device_key_id
            || packet.network_id != endpoint.network
            || !not_expired(&packet.expires_at)
        {
            return Err(changed());
        }
    }
    // The encrypted journal pins the exact packet across a lost response.
    let receipt = match membership_outbox::retained_ciphertext_receipt(home, grant, packet)? {
        Some(known) => known.state,
        None => {
            owner.verify(home)?;
            unattended(home)?;
            membership_outbox::send_retained_ciphertext(home, grant, &endpoint.address, packet)?
                .ok_or_else(changed)?
        }
    };
    let _lock = read();
    let mut state = core::load(home);
    if Endpoint::current(&state, &scope, grant)? != endpoint {
        return Err(changed());
    }
    let mut done = endpoint.clone();
    done.pending = None;
    done.answered.retain(|item| {
        state.context_proposals.iter().any(|p| {
            p.relay_receipt
                .as_ref()
                .is_some_and(|r| &r.message_id == item)
        })
    });
    done.answered.push(id.clone());
    state.inbox_endpoint = Some(done);
    let outcome = if receipt == "expired" {
        "expired"
    } else {
        "submitted"
    };
    audit_event(
        &mut state,
        "inbox_answer",
        &delivery::effect_digest(&effect),
        outcome,
    );
    core::save(home, &state).map_err(|_| changed())?;
    Ok(json!({"state":outcome,"question_id":id,"delivery":receipt}))
}
