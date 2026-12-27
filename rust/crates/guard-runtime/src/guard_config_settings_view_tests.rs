use super::*;
use crate::guard_config_resolve::run_command;
use guard_command::harness_identity::registered_harness_ids;

fn run(request: Value) -> Value {
    serde_json::from_slice(&run_command(request.to_string().as_bytes()).unwrap()).unwrap()
}

fn facts(
    level: &str,
    posture: &str,
    mode: &str,
    overrides: Value,
    locked: Value,
    risks: Value,
) -> (Value, Value) {
    let postures = json!({
        "protection_posture": posture, "mode": mode, "security_level": level,
        "harness_postures": overrides,
    });
    let risk = json!({
        "security_level": level, "protection_posture": posture,
        "protection_posture_explicit": true, "managed_locked_settings": locked,
        "risk_actions": risks, "harness_risk_actions": {},
        "harness_postures": overrides,
    });
    (postures, risk)
}

#[test]
fn settings_view_matches_both_original_read_operations_and_registry_order() {
    for (postures, facts) in [
        facts(
            "balanced",
            "protected",
            "prompt",
            json!({}),
            json!([]),
            json!({}),
        ),
        facts(
            "balanced",
            "watch",
            "observe",
            json!({"codex":"protected","cursor":"watch","unknown":"watch"}),
            json!([]),
            json!({}),
        ),
        facts(
            "strict",
            "extra_careful",
            "enforce",
            json!({"codex":"protected","cursor":"watch"}),
            json!(["mode"]),
            json!({"network_egress":"block"}),
        ),
    ] {
        let stamps = json!({"codex":"stale fixtures stay visible", "cursor":"2026-07-01T00:00:00Z",
                            "unknown":"outside registry"});
        let old_postures = run(
            json!({"schema":"guard-config-resolve.v1","op":"harness_postures",
            "postures":postures}),
        );
        let old_risk = run(
            json!({"schema":"guard-config-resolve.v1","op":"risk_actions","facts":facts,"harness":null}),
        );
        let new = run(
            json!({"schema":"guard-config-resolve.v1","op":"settings_policy_view",
            "postures":postures,"facts":facts,"watch":{
                "auto_revert_hours":24,"protection_posture":"protected","watch_entered_at":null,
                "harness_postures":{},"harness_watch_entered_at":stamps
            }}),
        );
        assert_eq!(new["ok"], true);
        let result = &new["result"];
        assert_eq!(result["risk_actions"], old_risk["result"]["risk_actions"]);
        assert_eq!(result["baseline"], old_postures["result"]["baseline"]);
        let names: Vec<_> = registered_harness_ids().collect();
        let rows = result["harness_posture_status"].as_array().unwrap();
        let expected = names
            .iter()
            .map(|name| {
                json!({
                    "harness": name, "posture": old_postures["result"]["effective"][name],
                    "override": postures["harness_postures"][name],
                    "inherited": postures["harness_postures"][name].is_null(),
                    "watch_entered_at": stamps[name],
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(rows, &expected);
        assert_eq!(
            result["harness_postures_effective"]
                .as_object()
                .unwrap()
                .len(),
            names.len()
        );
        for name in names {
            assert_eq!(
                result["harness_postures_effective"][name],
                old_postures["result"]["effective"][name]
            );
        }
        assert!(result["harness_postures_effective"]
            .get("unknown")
            .is_none());
        let locked = facts["managed_locked_settings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key == "mode");
        assert_eq!(result["harness_postures_locked"], locked);
    }
}

#[test]
fn missing_required_view_input_refuses_instead_of_defaulting() {
    let (postures, facts) = facts(
        "balanced",
        "protected",
        "prompt",
        json!({}),
        json!([]),
        json!({}),
    );
    let reply = run(
        json!({"schema":"guard-config-resolve.v1","op":"settings_policy_view",
        "postures":postures,"facts":facts}),
    );
    assert_eq!(
        reply,
        json!({"ok":false,"error":"guard_config_request_invalid"})
    );
}
