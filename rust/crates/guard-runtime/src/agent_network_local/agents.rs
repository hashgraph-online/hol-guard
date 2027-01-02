use super::core::{gate, now};
use super::core::{load, save};
use super::delivery::{audit_event, bounded_ascii, is_digest};
use super::*;

pub(super) fn private_peer(package: &AgentNetworkContextPackageV1) -> bool {
    matches!(
        package.disclosure_class.as_str(),
        "cluster-peer-v1" | "peer-question-v1" | "peer-answer-v1" | "peer-release-v1"
    )
}

/// Register a runtime using metadata only. The private runtime key and any
/// bearer material remain outside this local dashboard adapter.
pub(crate) fn register_agent(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    register_enabled(home, body)
}

pub(super) fn register_enabled(home: &Path, body: &Value) -> (u16, Value) {
    #[cfg(feature = "agent_network_mls")]
    if body.get("local_app").is_some() {
        return add_local_app(home, body);
    }
    let Some(network_id) = bounded_ascii(body.get("network_id"), 256) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(agent_id) =
        bounded_ascii(body.get("agent_id"), 256).filter(|id| !matches!(id.as_str(), "." | ".."))
    else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(display_name) = bounded_ascii(body.get("display_name"), 120) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(provider) = bounded_ascii(body.get("provider"), 64) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(fingerprint_sha256) = bounded_ascii(body.get("fingerprint_sha256"), 64) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(capability_digest) = bounded_ascii(body.get("capability_digest"), 64) else {
        return (400, json!({"error":"validation_failed"}));
    };
    if !is_digest(&fingerprint_sha256) || !is_digest(&capability_digest) {
        return (400, json!({"error":"validation_failed"}));
    }
    let public_key = body
        .get("public_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| value.len() == 43 || value.len() == 44)
        .and_then(|value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value)
                .ok()
        });
    if public_key.as_ref().is_none_or(|key| key.len() != 32) {
        return (400, json!({"error":"public_key_required"}));
    }
    let public_key = public_key.expect("checked above");
    let mut key_digest = Sha256::new();
    key_digest.update(&public_key);
    if hex::encode(key_digest.finalize()) != fingerprint_sha256 {
        return (400, json!({"error":"fingerprint_mismatch"}));
    }
    let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_key);
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    #[cfg(feature = "agent_network_mls")]
    if !mls_lifecycle::active_member(&state, &network_id) {
        return (403, json!({"error":"network_membership_required"}));
    }
    #[cfg(not(feature = "agent_network_mls"))]
    if !state
        .networks
        .iter()
        .any(|network| network.network_id == network_id)
    {
        return (403, json!({"error":"network_membership_required"}));
    }
    if let Some(existing) = state.agents.iter().find(|agent| agent.agent_id == agent_id) {
        if existing.network_id != network_id {
            return (409, json!({"error":"agent_network_conflict"}));
        }
        if existing.state == "revoked" {
            return (409, json!({"error":"agent_state_conflict"}));
        }
        if existing.public_key.as_deref() != Some(public_key.as_str())
            || existing.fingerprint_sha256 != fingerprint_sha256
            || existing.capability_digest != capability_digest
            || existing.provider != provider
            || existing.display_name != display_name
        {
            return (409, json!({"error":"agent_identity_conflict"}));
        }
        return (
            202,
            json!({
                "agent_id": existing.agent_id,
                "network_id": existing.network_id,
                "state": existing.state,
                "deduplicated": true,
                "plaintext": false,
            }),
        );
    }
    if state.agents.len() >= 256 {
        return (429, json!({"error":"agent_quota"}));
    }
    let timestamp = now();
    state.agents.push(AgentRecord {
        agent_id: agent_id.clone(),
        network_id: network_id.clone(),
        display_name,
        provider,
        fingerprint_sha256,
        capability_digest,
        public_key: Some(public_key),
        state: "pending_pairing".into(),
        registered_at: timestamp.clone(),
        last_seen_at: timestamp,
    });
    audit_event(
        &mut state,
        "runtime_registered",
        &agent_id,
        "pending_pairing",
    );
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        201,
        json!({"agent_id":agent_id,"network_id":network_id,"state":"pending_pairing","deduplicated":false,"plaintext":false}),
    )
}

// A local app uses this device's membership. It is never a trusted sender,
// an executable path, a project permission, or a separate relay identity.
#[cfg(feature = "agent_network_mls")]
fn add_local_app(home: &Path, body: &Value) -> (u16, Value) {
    let Some((network, reference, app)) = (|| {
        let network = bounded_ascii(body.get("network_id"), 128)?;
        let reference = bounded_ascii(body.get("device_ref"), 71)?;
        let app = bounded_ascii(body.get("local_app"), 64)?;
        let app = match app.as_str() {
            "grok-bot" => "grok-bot",
            "muse-cloud" => "muse-cloud",
            _ => guard_command::harness_identity::canonical_harness_id(&app)?,
        };
        (body.as_object()?.len() == 3).then_some((network, reference, app))
    })() else {
        return (400, json!({"error":"validation_failed"}));
    };
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    if network_status::device_reference(&state, &network).as_ref() != Some(&reference)
        || !mls_lifecycle::active_member(&state, &network)
    {
        return (409, json!({"error":"network_selection_changed"}));
    }
    let receipt = |id: &str, duplicate: bool| {
        json!({
            "agent_id":id, "network_id":network, "state":"local", "deduplicated":duplicate
        })
    };
    if let Some(existing) = state
        .agents
        .iter()
        .find(|a| a.network_id == network && a.provider == app && a.state == "local")
    {
        return (200, receipt(&existing.agent_id, true));
    }
    if state.agents.len() >= 256 {
        return (429, json!({"error":"agent_quota"}));
    }
    let id = format!(
        "local-{}",
        hex::encode(crate::encrypted_secret_store::random_bytes(16))
    );
    let timestamp = now();
    state.agents.push(AgentRecord {
        agent_id: id.clone(),
        network_id: network.clone(),
        display_name: "This device".into(),
        provider: app.into(),
        fingerprint_sha256: String::new(),
        capability_digest: String::new(),
        public_key: None,
        state: "local".into(),
        registered_at: timestamp.clone(),
        last_seen_at: timestamp,
    });
    audit_event(&mut state, "local_app_added", &id, "local");
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (201, receipt(&id, false))
}

pub(crate) fn list_agents(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let state = load(home);
    let items = state
        .agents
        .iter()
        .map(|agent| {
            json!({
                "agent_id": agent.agent_id,
                "network_id": agent.network_id,
                "display_name": agent.display_name,
                "provider": agent.provider,
                "fingerprint_prefix": agent.fingerprint_sha256.get(..12).unwrap_or_default(),
                // A matching signing key does not authenticate declared capabilities.
                "capability_state": "pending",
                "state": agent.state,
                "registered_at": agent.registered_at,
                "last_seen_at": agent.last_seen_at,
            })
        })
        .collect::<Vec<_>>();
    (
        200,
        json!({"items":items,"plaintext":false,"recovery_required":state.recovery.required}),
    )
}

pub(crate) fn review_agent(
    home: &Path,
    encoded_agent_id: &str,
    action: &str,
    body: &Value,
) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    review_enabled(home, encoded_agent_id, action, body)
}

pub(super) fn review_enabled(
    home: &Path,
    encoded_agent_id: &str,
    action: &str,
    body: &Value,
) -> (u16, Value) {
    let Ok(decoded) = percent_encoding::percent_decode_str(encoded_agent_id).decode_utf8() else {
        return (400, json!({"error":"validation_failed"}));
    };
    let agent_id = decoded.as_ref();
    if agent_id.is_empty() || agent_id.len() > 256 || !agent_id.is_ascii() {
        return (400, json!({"error":"validation_failed"}));
    }
    let next = match action {
        "approve" => "paired",
        "pause" => "paused",
        "revoke" => "revoked",
        _ => return (404, json!({"error":"not_found"})),
    };
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    {
        let Some(index) = state
            .agents
            .iter()
            .position(|agent| agent.agent_id == agent_id)
        else {
            return (404, json!({"error":"not_found"}));
        };
        #[cfg(feature = "agent_network_mls")]
        if next == "paired"
            && !mls_lifecycle::active_member(&state, &state.agents[index].network_id)
        {
            return (403, json!({"error":"network_membership_required"}));
        }
        let agent = &mut state.agents[index];
        if agent.state == "revoked" || (agent.state == "local" && action != "revoke") {
            return (409, json!({"error":"agent_state_conflict"}));
        }
        if next == "paired" {
            if !matches!(agent.state.as_str(), "pending_pairing" | "paused")
                || body.get("network_id").and_then(Value::as_str) != Some(agent.network_id.as_str())
                || body.get("expected_state").and_then(Value::as_str) != Some(agent.state.as_str())
                || body.get("expected_last_seen_at").and_then(Value::as_str)
                    != Some(agent.last_seen_at.as_str())
            {
                return (409, json!({"error":"agent_state_conflict"}));
            }
            let Some(fingerprint) = bounded_ascii(body.get("fingerprint_sha256"), 64) else {
                return (400, json!({"error":"fingerprint_confirmation_required"}));
            };
            if fingerprint != agent.fingerprint_sha256 {
                return (409, json!({"error":"fingerprint_mismatch"}));
            }
        }
        if agent.state == "local" {
            state.agents.retain(|item| item.agent_id != agent_id);
        } else {
            agent.state = next.into();
            agent.last_seen_at = now();
        }
    }
    audit_event(&mut state, "member_reviewed", agent_id, next);
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        200,
        json!({"agent_id":agent_id,"state":next,"plaintext":false}),
    )
}

pub(crate) fn list_audit(home: &Path, proof: bool) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let state = load(home);
    let mut body =
        json!({"items":state.audit,"plaintext":false,"recovery_required":state.recovery.required});
    if proof && !state.recovery.required && !state.audit.is_empty() {
        let Some(signature) = audit_proof(&state) else {
            return (503, json!({"error":"audit_proof_unavailable"}));
        };
        body["proof"] = signature;
    }
    (200, body)
}

// Authenticate a bounded local snapshot. Neither the caller nor a peer supplies
// the bytes to sign. Verify against a previously pinned device public key.
pub(super) fn audit_proof(state: &State) -> Option<Value> {
    let key = super::core::invite_key_pair(&state.device_secret)?;
    let codec = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut bytes = b"hol-cluster-audit/v1\0".to_vec();
    let rows: Vec<_> = state
        .audit
        .iter()
        .map(|item| {
            [
                &item.event_id,
                &item.action,
                &item.target_digest,
                &item.outcome,
                &item.at,
            ]
        })
        .collect();
    serde_json::to_writer(&mut bytes, &rows).ok()?;
    Some(json!({
        "schema":"hol-cluster-audit/v1",
        "public_key":codec.encode(key.public_key().as_ref()),
        "signature":codec.encode(key.sign(&bytes).as_ref()),
    }))
}

pub(crate) fn recovery(home: &Path, action: Option<&str>) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    if let Some(action) = action {
        if action != "acknowledge" {
            return (404, json!({"error":"not_found"}));
        }
        if state.recovery.required {
            state.recovery.required = false;
            state.recovery.acknowledged_at = Some(now());
            audit_event(&mut state, "recovery_acknowledged", "local-state", "ready");
            if let Err(error) = save(home, &state) {
                return (500, json!({"error":error}));
            }
        }
    }
    (
        200,
        json!({"required":state.recovery.required,"reason_code":state.recovery.reason_code,"acknowledged_at":state.recovery.acknowledged_at,"action":"verify_local_state","plaintext":false}),
    )
}

/// Admit, reject, or report a quarantined CIGAR context package. The package
/// remains opaque here. Only its id, state, and optional local reason are
/// persisted, so a hook can recover after a restart without exposing context
/// plaintext to the broker or to the dashboard transport.
pub(crate) fn context_action(
    home: &Path,
    package_id: &str,
    action: &str,
    body: &Value,
) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    if package_id.is_empty() || package_id.len() > 256 || !package_id.is_ascii() {
        return (400, json!({"error":"validation_failed"}));
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(feature = "agent_network_mls")]
    if action == "preview" {
        let state = load(home);
        if state
            .context_proposals
            .iter()
            .any(|p| p.package.package_id == package_id && private_peer(&p.package))
        {
            return (404, json!({"error":"not_found"}));
        }
        return super::context_workspace::preview_verified_context(&state, package_id);
    }
    let next_state = match action {
        "admit" => "admitted",
        "reject" => "rejected",
        "report" => "reported",
        _ => return (404, json!({"error":"not_found"})),
    };
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(256).collect::<String>());
    let mut state = load(home);
    let reviewed = body.get("ciphertext_digest").and_then(Value::as_str);
    if let Err(error) = transition_context(&mut state, package_id, next_state, reviewed) {
        return error;
    }
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        200,
        json!({"package_id":package_id,"state":next_state,"reason":reason}),
    )
}

pub(crate) fn transition_context(
    state: &mut State,
    package_id: &str,
    next_state: &str,
    reviewed: Option<&str>,
) -> Result<(), (u16, Value)> {
    let Some(proposal) = state
        .context_proposals
        .iter_mut()
        .find(|item| item.package.package_id == package_id && !private_peer(&item.package))
    else {
        return Err((404, json!({"error":"not_found"})));
    };
    let current = proposal
        .verified_source
        .as_ref()
        .map(|source| source.ciphertext_digest.as_str());
    if next_state == "admitted" && (proposal.cigar_scope_id.is_some() || current.is_some()) {
        return Err((409, json!({"error":"context_workspace_review_required"})));
    }
    if reviewed != current {
        return Err((409, json!({"error":"context_not_current"})));
    }
    if proposal.state != "quarantined" {
        return Err((409, json!({"error":"context_state_conflict"})));
    }
    if next_state == "admitted"
        && !super::context::context_is_current(&proposal.package, chrono::Utc::now())
    {
        return Err((409, json!({"error":"context_expired"})));
    }
    proposal.state = next_state.into();
    proposal.content_key = None;
    if let Some(digest) = reviewed {
        audit_event(state, "context_review", digest, next_state);
    }
    Ok(())
}
