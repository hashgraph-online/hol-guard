//! One pure display plan for the dashboard's effective policy configuration.
//! The status never writes settings or changes the action resolver.

use std::collections::BTreeMap;

use guard_contracts::{HarnessPostureConfigV1, RiskActionConfigV1};
use serde_json::{json, Value};

use crate::guard_config_harness as harness;
use crate::guard_config_resolve::risk_actions;

const INVALID: &str = "guard_config_request_invalid";

pub(crate) fn view(
    postures: &HarnessPostureConfigV1,
    facts: &RiskActionConfigV1,
    stamps: &BTreeMap<String, String>,
) -> Result<Value, &'static str> {
    // The previous Python rows use the validated bundled contract's order,
    // not the ordering of a map or an independent list of harnesses.
    let registry = crate::harness_contract_registry::dispatch(&json!({"op":"harnesses"}))
        .map_err(|_| INVALID)?;
    let names = registry["harnesses"].as_array().ok_or(INVALID)?;
    let baseline = harness::global_effective(&postures.protection_posture, &postures.mode);
    let resolved = harness::effective_map(baseline, &postures.harness_postures);
    let mut effective = BTreeMap::new();
    let mut rows = Vec::with_capacity(names.len());
    for name in names {
        let name = name.as_str().ok_or(INVALID)?;
        let posture = resolved.get(name).ok_or(INVALID)?;
        let override_value = postures.harness_postures.get(name);
        effective.insert(name.to_owned(), posture);
        rows.push(json!({
            "harness": name,
            "posture": posture,
            "override": override_value,
            "inherited": override_value.is_none(),
            "watch_entered_at": stamps.get(name),
        }));
    }
    let locked = facts.managed_locked_settings.iter().any(|key| {
        matches!(
            key.as_str(),
            "protection_posture" | "mode" | "security_level" | "harness_postures"
        )
    });
    Ok(json!({
        "baseline": baseline,
        "harness_postures_effective": effective,
        "harness_posture_status": rows,
        "harness_postures_locked": locked,
        "risk_actions": risk_actions(facts, None),
    }))
}

#[cfg(test)]
#[path = "guard_config_settings_view_tests.rs"]
mod tests;
