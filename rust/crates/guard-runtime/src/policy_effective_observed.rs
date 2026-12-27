//! The operator's exact MCP choices, laid over a composed policy.
//!
//! A configured restriction stays a floor: a choice can only tighten it, and
//! an exact allow never opens a hole in a configured namespace block.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use guard_policy_snapshot::{
    validate_effective_policy, validate_mcp_provider_actions, EffectiveNativePolicyV3,
    POLICY_SNAPSHOT_MAX_MCP_TOOL_ACTIONS,
};
use serde::Deserialize;
use serde_json::json;

use crate::guard_store_mcp_provider_reads::{provider_authority_hash, provider_choices};
use crate::guard_store_observed_mcp::observed_mcp_tool_actions;
use crate::hook_evidence_store_gate::hold_storage_gate;
use crate::local_store_read::{
    open_read_only_cached, schema_version, table_exists, STORE_FILE_NAME, SUPPORTED_SCHEMA_VERSION,
};

use super::{stricter, Fail, StringMap, ACTIONS, OBSERVED_BUDGET_BYTES, POLICY_INVALID};

const CAPACITY_EXCEEDED: &str = "native_mcp_permission_capacity_exceeded";
const PROVIDER_INVALID: &str = "native_policy_snapshot_provider_actions_invalid";
const STORE_UNAVAILABLE: &str = "native_policy_snapshot_policy_unavailable";
const STORE_SCHEMA_REQUIRED: &str = "native_policy_snapshot_mcp_store_schema_required";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Observed {
    #[serde(default)]
    mcp_tool_actions: StringMap,
    #[serde(default)]
    mcp_provider_actions: StringMap,
    #[serde(default)]
    mcp_provider_catalog_hash: Option<String>,
}

/// Read all three MCP policy inputs from the same committed store view.
pub(super) fn read_store(guard_home: &Path) -> Result<Observed, Fail> {
    let _gate =
        hold_storage_gate(guard_home, Duration::from_secs(5)).map_err(|_| STORE_UNAVAILABLE)?;
    let connection = open_read_only_cached(&guard_home.join(STORE_FILE_NAME))
        .map_err(|_| STORE_UNAVAILABLE)?
        .ok_or(STORE_SCHEMA_REQUIRED)?;
    let snapshot = connection
        .unchecked_transaction()
        .map_err(|_| STORE_UNAVAILABLE)?;
    match schema_version(&snapshot).map_err(|_| STORE_UNAVAILABLE)? {
        Some(SUPPORTED_SCHEMA_VERSION) => {}
        None => return Err(STORE_SCHEMA_REQUIRED),
        Some(version) if version < SUPPORTED_SCHEMA_VERSION => return Err(STORE_SCHEMA_REQUIRED),
        Some(_) => return Err(STORE_UNAVAILABLE),
    }
    if !table_exists(&snapshot, "local_cli_observation").map_err(|_| STORE_UNAVAILABLE)? {
        return Err(STORE_UNAVAILABLE);
    }
    let observed = json!({
        "mcp_tool_actions": observed_mcp_tool_actions(&snapshot).map_err(|_| STORE_UNAVAILABLE)?,
        "mcp_provider_actions": provider_choices(&snapshot).map_err(|_| STORE_UNAVAILABLE)?,
        "mcp_provider_catalog_hash": provider_authority_hash(&snapshot).map_err(|_| STORE_UNAVAILABLE)?,
    });
    if serde_json::to_vec(&observed)
        .map_err(|_| POLICY_INVALID)?
        .len() as u64
        > OBSERVED_BUDGET_BYTES
    {
        return Err("policy_effective_request_too_large");
    }
    serde_json::from_value(observed).map_err(|_| POLICY_INVALID)
}

fn restrictive(action: &str) -> bool {
    matches!(action, "block" | "review")
}

/// Keep every restriction; refuse capacity that would discard one. Allows
/// beyond the bound are dropped in a fixed order, so the result never
/// depends on the order the choices were read in.
fn bound(actions: StringMap, required: &BTreeSet<String>) -> Result<StringMap, Fail> {
    let restrictions = actions
        .values()
        .filter(|action| restrictive(action))
        .count();
    if restrictions > POLICY_SNAPSHOT_MAX_MCP_TOOL_ACTIONS {
        return Err(CAPACITY_EXCEEDED);
    }
    let mut ordered: Vec<(String, String)> = actions.into_iter().collect();
    ordered.sort_by(|(left, left_action), (right, right_action)| {
        let rank = |key: &String, action: &str| {
            (
                !restrictive(action),
                !required.contains(key),
                !key.ends_with('*'),
            )
        };
        rank(left, left_action.as_str())
            .cmp(&rank(right, right_action.as_str()))
            .then_with(|| left.cmp(right))
    });
    ordered.truncate(POLICY_SNAPSHOT_MAX_MCP_TOOL_ACTIONS);
    Ok(ordered.into_iter().collect())
}

fn tool_actions(policy: &mut EffectiveNativePolicyV3, observed: StringMap) -> Result<(), Fail> {
    if observed
        .values()
        .any(|action| !ACTIONS.contains(&action.as_str()))
    {
        return Err(POLICY_INVALID);
    }
    // The bound runs over the operator's choices before they meet the
    // configured map, so their own restrictions alone can exhaust it.
    let observed = bound(observed, &BTreeSet::new())?;
    let required: BTreeSet<String> = policy
        .mcp_tool_actions
        .iter()
        .filter(|(_, action)| *action == "block")
        .map(|(key, _)| key.clone())
        .collect();
    let namespaces: Vec<&str> = required
        .iter()
        .filter_map(|key| key.strip_suffix('*'))
        .collect();
    let mut merged = policy.mcp_tool_actions.clone();
    for (key, action) in observed {
        // An exact local choice is read before a configured namespace block,
        // so anything short of block would carve an exception out of it.
        // Existing configured restrictions remain floors.
        if action != "block" && namespaces.iter().any(|prefix| key.starts_with(*prefix)) {
            continue;
        }
        let next = stricter(merged.get(&key).map_or("allow", String::as_str), &action);
        merged.insert(key, next);
    }
    policy.mcp_tool_actions = bound(merged, &required)?;
    Ok(())
}

fn provider_actions(policy: &mut EffectiveNativePolicyV3, observed: StringMap) -> Result<(), Fail> {
    if !validate_mcp_provider_actions(&observed) {
        return Err(PROVIDER_INVALID);
    }
    let mut merged = policy.mcp_provider_actions.clone();
    for (key, action) in observed {
        let next = stricter(merged.get(&key).map_or("review", String::as_str), &action);
        merged.insert(key, next);
    }
    if !validate_mcp_provider_actions(&merged) {
        return Err(PROVIDER_INVALID);
    }
    policy.mcp_provider_actions = merged;
    Ok(())
}

pub(super) fn overlay(
    policy: &mut EffectiveNativePolicyV3,
    observed: Observed,
) -> Result<(), Fail> {
    if !observed.mcp_tool_actions.is_empty() {
        tool_actions(policy, observed.mcp_tool_actions)?;
    }
    if !observed.mcp_provider_actions.is_empty() {
        provider_actions(policy, observed.mcp_provider_actions)?;
    }
    if let Some(digest) = observed.mcp_provider_catalog_hash {
        policy.mcp_provider_catalog_hash = Some(digest);
    }
    validate_effective_policy(policy).map_err(|_| POLICY_INVALID)
}
