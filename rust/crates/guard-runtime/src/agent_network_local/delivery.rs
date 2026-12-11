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

pub(crate) fn propose_context(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let package: AgentNetworkContextPackageV1 = match serde_json::from_value(body.clone()) {
        Ok(value) => value,
        Err(_) => return (400, json!({"error":"validation_failed"})),
    };
    if package.validate().is_err() {
        return (400, json!({"error":"validation_failed"}));
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let (status, response, changed) = record_context(&mut state, package);
    if changed {
        if let Err(error) = save(home, &state) {
            return (500, json!({"error":error}));
        }
    }
    (status, response)
}

pub(super) fn record_context(
    state: &mut State,
    package: AgentNetworkContextPackageV1,
) -> (u16, Value, bool) {
    let now = chrono::Utc::now();
    if !context_is_current(&package, now) {
        return (409, json!({"error":"context_expired"}), false);
    }
    if let Some(existing) = state
        .context_proposals
        .iter()
        .find(|item| item.package.package_id == package.package_id)
    {
        if existing.package != package {
            return (409, json!({"error":"context_package_conflict"}), false);
        }
        return (
            202,
            json!({"package_id":package.package_id,"state":existing.state,"deduplicated":true}),
            false,
        );
    }
    state
        .context_proposals
        .retain(|proposal| context_is_current(&proposal.package, now));
    if state.context_proposals.len() >= MAX_CONTEXT_PROPOSALS {
        return (429, json!({"error":"context_quota"}), false);
    }
    let package_id = package.package_id.clone();
    state.context_proposals.push(ContextProposal {
        package,
        state: "quarantined".into(),
    });
    (
        202,
        json!({"package_id":package_id,"state":"quarantined","deduplicated":false}),
        true,
    )
}

pub(super) fn context_is_current(
    package: &AgentNetworkContextPackageV1,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    chrono::DateTime::parse_from_rfc3339(&package.expires_at).is_ok_and(|expiry| expiry > now)
}

pub(crate) fn list_context(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    (
        200,
        json!({"items":load(home).context_proposals,"plaintext":false}),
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

pub(crate) fn work_request(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let request: guard_contracts::AgentNetworkWorkRequestV1 =
        match serde_json::from_value(body.clone()) {
            Ok(request) => request,
            Err(_) => return (400, json!({"error":"validation_failed"})),
        };
    if request.validate().is_err() {
        return (400, json!({"error":"validation_failed"}));
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    if let Some(existing) = state
        .work
        .iter()
        .find(|item| item.request.work_id == request.work_id)
    {
        return (
            202,
            json!({
                "work_id": existing.request.work_id,
                "mode": existing.request.mode,
                "state": existing.state,
                "result_digest": existing.result_digest,
                "deduplicated": true,
                "execution": "ordinary_guard_approval_required",
                "plaintext": false,
            }),
        );
    }
    if state.work.len() >= 1000 {
        return (429, json!({"error":"work_quota"}));
    }
    let timestamp = now();
    state.work.push(WorkRecord {
        request: request.clone(),
        state: "awaiting_approval".into(),
        approval_digest: None,
        handoff_digest: None,
        result_digest: None,
        created_at: timestamp.clone(),
        updated_at: timestamp,
    });
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        202,
        json!({
            "work_id": request.work_id,
            "mode": request.mode,
            "state": "awaiting_approval",
            "deduplicated": false,
            "execution": "ordinary_guard_approval_required",
            "plaintext": false,
        }),
    )
}

pub(crate) fn list_work(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let state = load(home);
    (
        200,
        json!({"items": state.work.iter().map(|item| json!({
            "work_id": item.request.work_id,
            "mode": item.request.mode,
            "state": item.state,
            "budget_units": item.request.budget_units,
            "deadline_at": item.request.deadline_at,
            "result_digest": item.result_digest,
            "created_at": item.created_at,
            "updated_at": item.updated_at,
        })).collect::<Vec<_>>(), "plaintext": false}),
    )
}

pub(crate) fn work_action(home: &Path, work_id: &str, action: &str, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    if work_id.is_empty() || work_id.len() > 256 || !work_id.is_ascii() {
        return (400, json!({"error":"validation_failed"}));
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let Some(index) = state
        .work
        .iter()
        .position(|item| item.request.work_id == work_id)
    else {
        return (404, json!({"error":"not_found"}));
    };
    let (next, result_digest) = {
        let work = &mut state.work[index];
        let next = match action {
            "approve" => {
                if work.state != "awaiting_approval" {
                    return (409, json!({"error":"work_state_conflict"}));
                }
                let approval = body
                    .get("approval_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !is_digest(approval) {
                    return (400, json!({"error":"validation_failed"}));
                }
                work.approval_digest = Some(approval.into());
                "approved"
            }
            "start" => {
                if work.state != "approved" {
                    return (409, json!({"error":"work_state_conflict"}));
                }
                let approval = body
                    .get("approval_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let handoff = body
                    .get("handoff_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if work.approval_digest.as_deref() != Some(approval) || !is_digest(handoff) {
                    return (400, json!({"error":"validation_failed"}));
                }
                work.approval_digest = Some(approval.into());
                work.handoff_digest = Some(handoff.into());
                "running"
            }
            "pause" if work.state == "running" => "paused",
            "stop" if matches!(work.state.as_str(), "running" | "paused") => "stopped",
            "cancel" if matches!(work.state.as_str(), "awaiting_approval" | "paused") => "canceled",
            "expire"
                if matches!(
                    work.state.as_str(),
                    "awaiting_approval" | "running" | "paused"
                ) =>
            {
                if chrono::DateTime::parse_from_rfc3339(&work.request.deadline_at)
                    .map(|deadline| deadline.with_timezone(&chrono::Utc) <= chrono::Utc::now())
                    .unwrap_or(false)
                {
                    "expired"
                } else {
                    return (409, json!({"error":"work_not_expired"}));
                }
            }
            "result" if work.state == "running" => {
                let handoff = body
                    .get("handoff_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let result = body
                    .get("result_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if work.handoff_digest.as_deref() != Some(handoff) || !is_digest(result) {
                    return (409, json!({"error":"work_handoff_conflict"}));
                }
                work.result_digest = Some(result.into());
                "completed"
            }
            _ => return (409, json!({"error":"work_state_conflict"})),
        };
        work.state = next.into();
        work.updated_at = now();
        (next, work.result_digest.clone())
    };
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        200,
        json!({"work_id":work_id,"state":next,"result_digest":result_digest,"plaintext":false}),
    )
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
    let mut event = Sha256::new();
    event.update(action.as_bytes());
    event.update(target.as_bytes());
    event.update(outcome.as_bytes());
    event.update(state.audit.len().to_le_bytes());
    state.audit.push(AuditRecord {
        event_id: hex::encode(event.finalize()),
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
