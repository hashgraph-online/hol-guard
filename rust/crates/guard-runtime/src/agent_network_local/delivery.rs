use super::core::{gate, now};
use super::core::{load, save};
use super::*;

pub(crate) fn admit(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let envelope: AgentNetworkCiphertextEnvelopeV1 = match serde_json::from_value(body.clone()) {
        Ok(value) => value,
        Err(_) => return (400, json!({"error":"validation_failed"})),
    };
    if envelope.validate().is_err() {
        return (400, json!({"error":"validation_failed"}));
    }
    if !guard_contracts::envelope_lifetime_valid(&envelope, std::time::SystemTime::now()) {
        return (400, json!({"error":"message_expired_or_invalid_lifetime"}));
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !guard_contracts::envelope_lifetime_valid(&envelope, std::time::SystemTime::now()) {
        return (400, json!({"error":"message_expired_or_invalid_lifetime"}));
    }
    let mut state = load(home);
    if !state
        .networks
        .iter()
        .any(|network| network.network_id == envelope.network_id)
    {
        return (403, json!({"error":"network_membership_required"}));
    }
    let Some(sender) = state.agents.iter().find(|agent| {
        agent.agent_id == envelope.sender_key_id
            && agent.network_id == envelope.network_id
            && agent.state == "paired"
            && agent.public_key.is_some()
    }) else {
        return (403, json!({"error":"sender_not_paired"}));
    };
    let Some(public_key) = sender.public_key.as_deref().and_then(|value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(value)
            .ok()
    }) else {
        return (403, json!({"error":"sender_key_invalid"}));
    };
    let signing_bytes = envelope_signing_bytes(&envelope);
    let Some(signature) = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&envelope.signature)
        .ok()
    else {
        return (400, json!({"error":"invalid_signature"}));
    };
    if ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
        .verify(&signing_bytes, &signature)
        .is_err()
    {
        return (403, json!({"error":"signature_invalid"}));
    }
    let (status, body, changed) = record_envelope(&mut state, envelope);
    if !changed {
        return (status, body);
    }
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (status, body)
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn stamp_envelope(
    envelope: &mut AgentNetworkCiphertextEnvelopeV1,
    expires_at: Option<&str>,
) -> Result<(), (u16, Value)> {
    let mut random = [0u8; 28];
    getrandom::fill(&mut random)
        .map_err(|_| (500, json!({"error":"network_random_unavailable"})))?;
    envelope.message_id = message_uuid(&mut random);
    envelope.idempotency_key.clone_from(&envelope.message_id);
    envelope.nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&random[16..]);
    let now = chrono::Utc::now();
    envelope.created_at = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut expiry = now + chrono::Duration::days(1);
    if let Some(value) = expires_at {
        let deadline = chrono::DateTime::parse_from_rfc3339(value)
            .map_err(|_| (400, json!({"error":"network_context_package_invalid"})))?;
        expiry = expiry.min(deadline.to_utc());
        if expiry.timestamp() <= now.timestamp() {
            return Err((409, json!({"error":"network_context_expired"})));
        }
    }
    envelope.expires_at = expiry.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    envelope.aad_sha256.clear();
    envelope.aad_sha256 = hex::encode(Sha256::digest(envelope_signing_bytes(envelope)));
    Ok(())
}

pub(crate) fn envelope_signing_bytes(envelope: &AgentNetworkCiphertextEnvelopeV1) -> Vec<u8> {
    let mut unsigned = envelope.clone();
    unsigned.signature.clear();
    serde_json::to_vec(&unsigned).unwrap_or_default()
}

pub(crate) fn record_envelope(
    state: &mut State,
    envelope: AgentNetworkCiphertextEnvelopeV1,
) -> (u16, Value, bool) {
    let current_epoch = state
        .epochs
        .iter()
        .find(|item| item.network_id == envelope.network_id)
        .map(|item| item.epoch);
    if current_epoch.is_some_and(|epoch| envelope.epoch < epoch) {
        return (409, json!({"error":"stale_epoch"}), false);
    }
    let Ok(encoded) = serde_json::to_vec(&envelope) else {
        return (400, json!({"error":"validation_failed"}), false);
    };
    let envelope_sha256 = hex::encode(Sha256::digest(encoded));
    if let Some(existing) = state.replay.iter().find(|item| {
        item.network_id == envelope.network_id && item.idempotency_key == envelope.idempotency_key
    }) {
        if existing.message_id == envelope.message_id
            && existing
                .envelope_sha256
                .as_ref()
                .is_none_or(|digest| digest == &envelope_sha256)
        {
            return (
                202,
                json!({"message_id":existing.message_id,"deduplicated":true,"state":"accepted"}),
                false,
            );
        }
        return (409, json!({"error":"idempotency_conflict"}), false);
    }
    if state.replay.iter().any(|item| {
        item.network_id == envelope.network_id && item.message_id == envelope.message_id
    }) {
        return (409, json!({"error":"message_replay_conflict"}), false);
    }
    if state.pending.len() >= MAX_PENDING_ENVELOPES {
        state.pending.remove(0);
    }
    if state.replay.len() >= MAX_REPLAY_RECORDS {
        state.replay.remove(0);
    }
    if let Some(epoch) = state
        .epochs
        .iter_mut()
        .find(|item| item.network_id == envelope.network_id)
    {
        epoch.epoch = envelope.epoch;
    } else {
        state.epochs.push(NetworkEpoch {
            network_id: envelope.network_id.clone(),
            epoch: envelope.epoch,
        });
    }
    let id = envelope.message_id.clone();
    state.replay.push(ReplayRecord {
        network_id: envelope.network_id.clone(),
        message_id: envelope.message_id.clone(),
        idempotency_key: envelope.idempotency_key.clone(),
        epoch: envelope.epoch,
        envelope_sha256: Some(envelope_sha256),
    });
    state.pending.push(envelope);
    (
        202,
        json!({"message_id":id,"deduplicated":false,"state":"accepted"}),
        true,
    )
}
pub(crate) fn list(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    (200, json!({"items":load(home).pending,"plaintext":false}))
}

#[cfg(feature = "agent_network_mls")]
pub(super) fn message_uuid(random: &mut [u8]) -> String {
    random[6] = (random[6] & 0x0f) | 0x40;
    random[8] = (random[8] & 0x3f) | 0x80;
    let hex = hex::encode(&random[..16]);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

pub(crate) fn hook_effect(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let effect: guard_contracts::AgentNetworkHookEffectV1 =
        match serde_json::from_value(body.clone()) {
            Ok(effect) => effect,
            Err(_) => return (400, json!({"error":"validation_failed"})),
        };
    let response = guard_hook_core::review_agent_network_effect(&effect);
    #[cfg(feature = "agent_network_mls")]
    if response.decision == "allow"
        && matches!(&effect, guard_contracts::AgentNetworkHookEffectV1::Submit(binding)
            if binding.content_class == "encrypted_context")
    {
        return submit_context_through_resident(home, &effect);
    }
    let status = if response.decision == "allow" {
        200
    } else {
        403
    };
    let effect_digest = effect_digest(&effect);
    if response.decision == "allow" {
        let _state_lock = NETWORK_STATE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut state = load(home);
        if !state
            .hook_effects
            .iter()
            .any(|receipt| receipt.effect_digest == effect_digest)
        {
            state.hook_effects.push(HookEffectReceipt {
                effect_digest: effect_digest.clone(),
                state: "prepared".into(),
                created_at: now(),
            });
            if state.hook_effects.len() > MAX_HOOK_EFFECTS {
                let excess = state.hook_effects.len() - MAX_HOOK_EFFECTS;
                state.hook_effects.drain(..excess);
            }
            if let Err(error) = save(home, &state) {
                return (500, json!({"error":error}));
            }
        }
    }
    (
        status,
        json!({"schema_version":guard_contracts::AGENT_NETWORK_HOOK_SCHEMA_V1,"effect":effect,"effect_digest":effect_digest,"review":response}),
    )
}

#[cfg(feature = "agent_network_mls")]
fn submit_context_through_resident(
    home: &Path,
    effect: &guard_contracts::AgentNetworkHookEffectV1,
) -> (u16, Value) {
    let request = json!({"operation":"agent_network_hook","request":effect});
    let unavailable = || (503, json!({"error":"network_context_delivery_pending"}));
    let Ok(encoded) = serde_json::to_vec(&request) else {
        return unavailable();
    };
    let Ok(home) = std::fs::canonicalize(home) else {
        return unavailable();
    };
    let Ok(reply) = crate::managed_resident::client_request(
        &home.join("native-runtime"),
        &encoded,
        std::time::Duration::from_secs(8),
    ) else {
        return unavailable();
    };
    let Ok(reply) = serde_json::from_slice::<Value>(&reply) else {
        return unavailable();
    };
    if reply["schema_version"] != guard_contracts::AGENT_NETWORK_HOOK_SCHEMA_V1
        || reply["effect"] != request["request"]
        || reply["effect_digest"] != effect_digest(effect)
        || reply["review"]["decision"] != "allow"
    {
        return unavailable();
    }
    match reply["dispatch_error"].as_str() {
        // Release eligibility can change without invalidating the approved ciphertext.
        Some("alpha_capability_unavailable") => {
            return (
                503,
                json!({
                    "error":"alpha_capability_unavailable",
                    "version":option_env!("HOL_GUARD_PACKAGE_VERSION")
                }),
            );
        }
        Some("network_context_rate_limited") => {
            return (429, json!({"error":"network_context_rate_limited"}));
        }
        Some(
            "network_context_approval_stale"
            | "network_context_grant_changed"
            | "network_context_approval_required",
        ) => {
            return (409, json!({"error":reply["dispatch_error"]}));
        }
        Some(_) => return unavailable(),
        None => {}
    }
    if reply["dispatch"]["message_id"].as_str().is_none()
        || !matches!(
            reply["dispatch"]["state"].as_str(),
            Some("accepted" | "acknowledged" | "peer_verified" | "expired")
        )
    {
        return unavailable();
    }
    (200, reply)
}

pub(crate) fn effect_digest(effect: &guard_contracts::AgentNetworkHookEffectV1) -> String {
    let bytes = serde_json::to_vec(effect).unwrap_or_default();
    let mut digest = Sha256::new();
    digest.update(b"hol-agent-network-hook-effect|v1|");
    digest.update(bytes);
    hex::encode(digest.finalize())
}

pub(crate) fn hook_effect_action(home: &Path, effect_digest: &str, action: &str) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    if !is_digest(effect_digest) {
        return (400, json!({"error":"validation_failed"}));
    }
    #[cfg(feature = "agent_network_mls")]
    if action == "cancel" {
        return match super::broker::context_dispatch::cancel_unsent(home, effect_digest) {
            Ok(()) => (
                200,
                json!({"state":"canceled","effect_digest":effect_digest}),
            ),
            Err(_) => (409, json!({"error":"network_context_cancel_conflict"})),
        };
    }
    let next_state = match action {
        "submit" => "submitted",
        "receive" => "received",
        _ => return (404, json!({"error":"not_found"})),
    };
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    if let Err(error) = transition_hook_effect(&mut state, effect_digest, next_state) {
        return error;
    }
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        200,
        json!({"effect_digest":effect_digest,"state":next_state,"plaintext":false}),
    )
}

pub(crate) fn transition_hook_effect(
    state: &mut State,
    effect_digest: &str,
    next_state: &str,
) -> Result<(), (u16, Value)> {
    let Some(receipt) = state
        .hook_effects
        .iter_mut()
        .find(|receipt| receipt.effect_digest == effect_digest)
    else {
        return Err((404, json!({"error":"not_found"})));
    };
    if !matches!(receipt.state.as_str(), "prepared" | "submitted")
        || (next_state == "submitted" && receipt.state != "prepared")
    {
        return Err((409, json!({"error":"hook_effect_state_conflict"})));
    }
    receipt.state = next_state.into();
    Ok(())
}

pub(crate) fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn bounded_ascii(value: Option<&Value>, max: usize) -> Option<String> {
    let value = value?.as_str()?.trim();
    (!value.is_empty() && value.len() <= max && value.is_ascii()).then(|| value.to_owned())
}

pub(crate) fn audit_event(state: &mut State, action: &str, target: &str, outcome: &str) {
    let mut digest = Sha256::new();
    digest.update(b"hol-agent-network-audit-target|v1|");
    digest.update(target.as_bytes());
    state.audit.push(AuditRecord {
        // Length stops advancing once retention begins.
        event_id: hex::encode(crate::encrypted_secret_store::random_bytes(32)),
        action: action.to_owned(),
        target_digest: hex::encode(digest.finalize()),
        outcome: outcome.to_owned(),
        at: now(),
    });
    if state.audit.len() > MAX_AUDIT_RECORDS {
        let excess = state.audit.len() - MAX_AUDIT_RECORDS;
        state.audit.drain(..excess);
    }
}
