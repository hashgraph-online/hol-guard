use super::core::{gate, load, save};
use super::*;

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
