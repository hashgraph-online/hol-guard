//! Persist a human-approved ciphertext effect before a hook may submit it.
use super::*;
use crate::agent_network_local::context::context_envelope_signing_bytes;
use crate::agent_network_local::core::{load, save};
use crate::agent_network_local::mls_lifecycle::{encode, restore_group};
use guard_context_assistance::RuntimeError;
use guard_contracts::AgentNetworkApprovalBindingV1;

pub(in crate::agent_network_local) const MAX_CONTEXT_DISPATCHES: usize = 256;
const RECEIPT_RECONCILIATION_GRACE: chrono::TimeDelta = chrono::TimeDelta::minutes(5);

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Approved,
    Submitting,
    Retrying,
    Accepted,
    Acknowledged,
    PeerVerified,
    Expired,
    Stale,
}

enum PhaseObservation {
    Relay(Phase),
    Acknowledgment(Option<String>),
    MissingAfterExpiry,
    ExpiredBeforeFirstTransport,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContextDispatch {
    workspace_id: String,
    runtime_id: String,
    recipient_uaid: String,
    binding: AgentNetworkApprovalBindingV1,
    envelope: AgentNetworkCiphertextEnvelopeV1,
    phase: Phase,
}

fn dispatch_status(entry: &ContextDispatch) -> Value {
    let phase = if entry.phase == Phase::Retrying {
        Phase::Submitting
    } else {
        entry.phase
    };
    json!({"message_id":entry.envelope.message_id,"state":phase})
}

fn retain_for_receipt(entry: &ContextDispatch, now: chrono::DateTime<chrono::Utc>) -> bool {
    let cutoff = if matches!(
        entry.phase,
        Phase::Submitting | Phase::Retrying | Phase::Accepted
    ) {
        now - RECEIPT_RECONCILIATION_GRACE
    } else {
        now
    };
    chrono::DateTime::parse_from_rfc3339(&entry.envelope.expires_at)
        .is_ok_and(|until| until > cutoff)
}

pub(in crate::agent_network_local) fn pending_sends(state: &State, network_id: &str) -> Vec<Value> {
    let now = chrono::Utc::now();
    state
        .context_dispatches
        .iter()
        .rev()
        .filter(|entry| {
            entry.binding.network_id == network_id
                && matches!(
                    entry.phase,
                    Phase::Approved | Phase::Submitting | Phase::Retrying | Phase::Accepted
                )
                && retain_for_receipt(entry, now)
        })
        .map(|entry| {
            let state = if entry.phase == Phase::Accepted {
                "accepted"
            } else {
                "approved"
            };
            json!({"message_id":entry.envelope.message_id,"state":state,
                "can_cancel":entry.phase == Phase::Approved,
                "expires_at":entry.envelope.expires_at,
                "recipient_uaid":entry.recipient_uaid,"binding":entry.binding})
        })
        .collect()
}

fn audit_target(envelope: &AgentNetworkCiphertextEnvelopeV1) -> Result<String, &'static str> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&envelope.ciphertext)
        .map_err(|_| "network_context_ciphertext_invalid")?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

pub(in crate::agent_network_local) fn cancel_unsent(
    home: &Path,
    digest: &str,
) -> Result<(), &'static str> {
    stop_delivery(home, digest, false)
}

pub(in crate::agent_network_local) fn stop_delivery(
    home: &Path,
    digest: &str,
    stop_retries: bool,
) -> Result<(), &'static str> {
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .map_err(|_| "network_state_unavailable")?;
    let mut state = load(home);
    let entry = state
        .context_dispatches
        .iter_mut()
        .find(|item| {
            item.binding.effect_digest == digest
                && (item.phase == Phase::Approved
                    || stop_retries && matches!(item.phase, Phase::Submitting | Phase::Retrying))
        })
        .ok_or("network_context_cancel_conflict")?;
    // In-flight submissions may finish, but the spent binding cannot start another.
    entry.phase = Phase::Stale;
    let target = audit_target(&entry.envelope)?;
    let outcome = if stop_retries { "stopped" } else { "cancelled" };
    super::super::delivery::audit_event(&mut state, "context_send", &target, outcome);
    save(home, &state)
}

fn current_routing<'a>(
    state: &'a State,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> Option<(&'a str, &'a str)> {
    state
        .networks
        .iter()
        .find(|network| network.network_id == envelope.network_id)?
        .membership_routing
        .as_ref()?
        .context_address(&envelope.recipient_key_id)
}

pub(crate) fn approve_context_envelope(
    home: &Path,
    workspace_id: &str,
    policy_generation: u64,
    reviewed_recipient: &str,
    envelope: AgentNetworkCiphertextEnvelopeV1,
) -> Result<Value, RuntimeError> {
    gate(home).map_err(|_| RuntimeError::ScopeDenied)?;
    approve_context_envelope_enabled(
        home,
        workspace_id,
        policy_generation,
        reviewed_recipient,
        envelope,
    )
    .map_err(approval_error)
}

fn approval_error(code: &str) -> RuntimeError {
    // The daemon can commit an inbox update during resident review. Never
    // retry a write on the user's behalf against a different snapshot.
    match code {
        "network_state_changed" | "network_state_busy" => RuntimeError::Busy,
        _ => RuntimeError::ScopeDenied,
    }
}

fn approve_context_envelope_enabled(
    home: &Path,
    workspace_id: &str,
    policy_generation: u64,
    reviewed_recipient: &str,
    envelope: AgentNetworkCiphertextEnvelopeV1,
) -> Result<Value, &'static str> {
    if envelope.validate().is_err()
        || !is_uuid(&envelope.message_id)
        || envelope.conversation_id.as_deref()
            != Some(agent_network_transport::CONTEXT_CONVERSATION_ID)
        || !guard_contracts::envelope_lifetime_valid(&envelope, std::time::SystemTime::now())
    {
        return Err("network_context_envelope_invalid");
    }
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .map_err(|_| "network_state_unavailable")?;
    let mut state = load(home);
    let group =
        restore_group(&state, &envelope.network_id).map_err(|_| "network_group_unavailable")?;
    if envelope.sender_key_id != state.device_key_id
        || envelope.epoch != group.current_epoch()
        || !group.contains_peer(envelope.recipient_key_id.as_bytes())
        || group
            .sign_context_envelope(&context_envelope_signing_bytes(&envelope))
            .ok()
            .is_none_or(|signature| encode(&signature) != envelope.signature)
    {
        return Err("network_context_envelope_unverified");
    }
    let (runtime_id, recipient_uaid) =
        current_routing(&state, &envelope).ok_or("network_context_recipient_route_unavailable")?;
    // A route can change without rotating the MLS key or advancing the epoch.
    if reviewed_recipient != recipient_uaid {
        return Err("network_context_approval_stale");
    }
    let grant = load_grant(home, &json!({"runtime_id":runtime_id}))
        .map_err(|_| "network_context_grant_unavailable")?;
    if !super::membership_outbox::valid_peer_address(&grant, recipient_uaid) {
        return Err("network_context_recipient_route_unavailable");
    }
    let mut effect = Sha256::new();
    effect.update(b"hol-network-context-dispatch/v1\0");
    effect.update(workspace_id.as_bytes());
    effect.update([0]);
    effect.update(serde_json::to_vec(&envelope).map_err(|_| "network_context_envelope_invalid")?);
    let binding = AgentNetworkApprovalBindingV1 {
        schema_version: guard_contracts::AGENT_NETWORK_HOOK_SCHEMA_V1.into(),
        network_id: envelope.network_id.clone(),
        recipient_key_id: envelope.recipient_key_id.clone(),
        capability_digest: hex::encode(Sha256::digest(grant.grant_id.as_bytes())),
        content_class: "encrypted_context".into(),
        policy_generation,
        effect_digest: hex::encode(effect.finalize()),
    };
    if let Some(existing) = state
        .context_dispatches
        .iter()
        .find(|entry| entry.envelope.message_id == envelope.message_id)
    {
        if existing.workspace_id != workspace_id
            || existing.binding != binding
            || existing.runtime_id != runtime_id
            || existing.recipient_uaid != recipient_uaid
        {
            return Err("network_context_approval_conflict");
        }
        return Ok(json!({"binding":binding,"status":dispatch_status(existing)}));
    }
    let entry = ContextDispatch {
        workspace_id: workspace_id.into(),
        runtime_id: runtime_id.into(),
        recipient_uaid: recipient_uaid.into(),
        binding,
        envelope,
        phase: Phase::Approved,
    };
    let now = chrono::Utc::now();
    state
        .context_dispatches
        .retain(|entry| retain_for_receipt(entry, now));
    if state.context_dispatches.len() >= MAX_CONTEXT_DISPATCHES {
        return Err("network_context_dispatch_quota");
    }
    let response = json!({"binding":entry.binding,"status":dispatch_status(&entry)});
    let target = audit_target(&entry.envelope)?;
    super::super::delivery::audit_event(&mut state, "context_send", &target, "approved");
    state.context_dispatches.push(entry);
    save(home, &state)?;
    Ok(response)
}

fn delivery_error((status, body): (u16, Value)) -> &'static str {
    match status {
        429 => "network_context_rate_limited",
        409 if body["error"] == "alpha_capability_unavailable" => "alpha_capability_unavailable",
        _ => "network_context_delivery_pending",
    }
}

pub(crate) fn dispatch_context(
    home: &Path,
    policy_generation: impl FnOnce() -> Result<u64, &'static str>,
    binding: &AgentNetworkApprovalBindingV1,
) -> Result<Value, &'static str> {
    gate(home).map_err(|_| "network_disabled")?;
    dispatch_context_enabled(
        home,
        policy_generation,
        binding,
        |grant, entry| {
            super::membership_outbox::retained_ciphertext_receipt(home, grant, &entry.envelope)
                .map_err(delivery_error)
        },
        |grant, entry| {
            super::membership_outbox::send_retained_ciphertext(
                home,
                grant,
                &entry.recipient_uaid,
                &entry.envelope,
            )
            .map_err(delivery_error)
        },
    )
}

fn dispatch_context_enabled(
    home: &Path,
    policy_generation: impl FnOnce() -> Result<u64, &'static str>,
    binding: &AgentNetworkApprovalBindingV1,
    receipt: impl FnOnce(
        &PairedGrant,
        &ContextDispatch,
    ) -> Result<Option<super::membership_outbox::DeliveryReceipt>, &'static str>,
    submit: impl FnOnce(&PairedGrant, &ContextDispatch) -> Result<Option<String>, &'static str>,
) -> Result<Value, &'static str> {
    let lock = NETWORK_STATE_LOCK
        .lock()
        .map_err(|_| "network_state_unavailable")?;
    let state = load(home);
    let entry = state
        .context_dispatches
        .iter()
        .find(|entry| &entry.binding == binding)
        .ok_or("network_context_approval_required")?;
    if matches!(
        entry.phase,
        Phase::PeerVerified | Phase::Acknowledged | Phase::Expired
    ) {
        return Ok(dispatch_status(entry));
    }
    drop(lock);
    // A receipt lookup cannot spend an approval. Check it first so retries
    // after policy or membership changes can still observe prior delivery.
    let grant = load_grant(home, &json!({"runtime_id":entry.runtime_id}))
        .map_err(|_| "network_context_grant_unavailable")?;
    if let Some(receipt) = receipt(&grant, entry)? {
        let observation = if receipt.state == "acknowledged" {
            PhaseObservation::Acknowledgment(receipt.peer_signature)
        } else {
            PhaseObservation::Relay(relay_phase(&receipt.state))
        };
        return save_phase(home, binding, observation);
    }
    if !not_expired(&entry.envelope.expires_at) {
        return save_phase(home, binding, PhaseObservation::MissingAfterExpiry);
    }
    if entry.phase == Phase::Stale {
        return Err("network_context_approval_stale");
    }

    let generation = policy_generation()?;
    let lock = NETWORK_STATE_LOCK
        .lock()
        .map_err(|_| "network_state_unavailable")?;
    let mut state = load(home);
    let index = state
        .context_dispatches
        .iter()
        .position(|entry| &entry.binding == binding)
        .ok_or("network_context_approval_required")?;
    let entry = &state.context_dispatches[index];
    match entry.phase {
        Phase::PeerVerified | Phase::Acknowledged | Phase::Expired => {
            return Ok(dispatch_status(entry))
        }
        Phase::Accepted => return Err("network_context_delivery_pending"),
        Phase::Stale => return Err("network_context_approval_stale"),
        Phase::Approved | Phase::Submitting | Phase::Retrying => {}
    }
    if let Err(code) = check_send_approval(&state, entry, generation, &grant) {
        if matches!(
            code,
            "network_context_approval_stale" | "network_context_grant_changed"
        ) {
            if matches!(entry.phase, Phase::Submitting | Phase::Retrying) {
                return Err("network_context_delivery_pending");
            }
            let target = audit_target(&entry.envelope)?;
            state.context_dispatches[index].phase = Phase::Stale;
            super::super::delivery::audit_event(&mut state, "context_send", &target, "stale");
            save(home, &state)?;
        }
        return Err(code);
    }
    // Persist the attempt before transport. A missing receipt cannot prove an
    // earlier request failed while the relay may still be accepting it.
    // Once a second attempt starts, neither attempt can prove the other stayed local.
    let first_attempt = entry.phase == Phase::Approved;
    state.context_dispatches[index].phase = if first_attempt {
        Phase::Submitting
    } else {
        Phase::Retrying
    };
    save(home, &state)?;
    drop(lock);
    let observation = match submit(&grant, &state.context_dispatches[index])? {
        Some(status) => PhaseObservation::Relay(relay_phase(&status)),
        None if first_attempt => PhaseObservation::ExpiredBeforeFirstTransport,
        None => PhaseObservation::MissingAfterExpiry,
    };
    save_phase(home, binding, observation)
}

fn check_send_approval(
    state: &State,
    entry: &ContextDispatch,
    generation: u64,
    grant: &PairedGrant,
) -> Result<(), &'static str> {
    if generation != entry.binding.policy_generation
        || !super::membership_outbox::valid_peer_address(grant, &entry.recipient_uaid)
        || current_routing(state, &entry.envelope)
            != Some((entry.runtime_id.as_str(), entry.recipient_uaid.as_str()))
    {
        return Err("network_context_approval_stale");
    }
    let group = restore_group(state, &entry.envelope.network_id)
        .map_err(|_| "network_group_unavailable")?;
    if group.require_active().is_err()
        || group.current_epoch() != entry.envelope.epoch
        || !group.contains_peer(entry.envelope.recipient_key_id.as_bytes())
    {
        return Err("network_context_approval_stale");
    }
    if entry.binding.capability_digest != hex::encode(Sha256::digest(grant.grant_id.as_bytes())) {
        return Err("network_context_grant_changed");
    }
    Ok(())
}

fn relay_phase(status: &str) -> Phase {
    match status {
        "acknowledged" => Phase::Acknowledged,
        "expired" => Phase::Expired,
        _ => Phase::Accepted,
    }
}

fn save_phase(
    home: &Path,
    binding: &AgentNetworkApprovalBindingV1,
    observation: PhaseObservation,
) -> Result<Value, &'static str> {
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .map_err(|_| "network_state_unavailable")?;
    let mut latest = load(home);
    let index = latest
        .context_dispatches
        .iter()
        .position(|entry| &entry.binding == binding)
        .ok_or("network_context_approval_required")?;
    let entry = &latest.context_dispatches[index];
    let phase = match observation {
        PhaseObservation::Acknowledgment(Some(proof))
            if super::super::context::verifies_delivery(&latest, &entry.envelope, &proof) =>
        {
            Phase::PeerVerified
        }
        PhaseObservation::Acknowledgment(_) => Phase::Acknowledged,
        PhaseObservation::Relay(phase) => phase,
        PhaseObservation::ExpiredBeforeFirstTransport if entry.phase == Phase::Submitting => {
            Phase::Expired
        }
        PhaseObservation::MissingAfterExpiry | PhaseObservation::ExpiredBeforeFirstTransport => {
            match entry.phase {
                Phase::Approved | Phase::Stale => Phase::Expired,
                Phase::Submitting | Phase::Retrying => {
                    return Err("network_context_delivery_pending")
                }
                Phase::Accepted | Phase::PeerVerified | Phase::Acknowledged | Phase::Expired => {
                    return Ok(dispatch_status(entry));
                }
            }
        }
    };
    let entry = &mut latest.context_dispatches[index];
    let previous = entry.phase;
    if entry.phase != Phase::PeerVerified
        && (matches!(phase, Phase::PeerVerified | Phase::Acknowledged)
            || !matches!(entry.phase, Phase::Acknowledged | Phase::Expired))
    {
        entry.phase = phase;
    }
    let response = dispatch_status(entry);
    // Keep the outcome with its original approval even if the browser closes
    // before it reads the response. Rechecking a receipt is not a new event.
    if previous != entry.phase {
        let outcome = match entry.phase {
            Phase::Accepted => Some("relayed"),
            Phase::Acknowledged => Some("acknowledged"),
            Phase::PeerVerified => Some("peer_verified"),
            Phase::Expired => Some("expired"),
            Phase::Approved | Phase::Submitting | Phase::Retrying | Phase::Stale => None,
        };
        if let Some(outcome) = outcome {
            let target = audit_target(&entry.envelope)?;
            super::super::delivery::audit_event(&mut latest, "context_send", &target, outcome);
        }
    }
    save(home, &latest)?;
    Ok(response)
}

#[cfg(test)]
mod tests;
