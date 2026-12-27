use super::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

// Canonicalize explicitly even if serde_json's map implementation changes.
fn sorted(value: Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
        Value::Object(items) => {
            let ordered: BTreeMap<_, _> = items.into_iter().map(|(k, v)| (k, sorted(v))).collect();
            Value::Object(ordered.into_iter().collect())
        }
        other => other,
    }
}

#[test]
fn actual_legacy_python_render_projection_oracle() {
    // SHA-256 extracted from the actual checked-in Python renderer's plain
    // lines and inert Rich construction records (not a hand-written expected
    // Rust plan), over its 27,648 synthetic structurally distinct grid rows
    // including repeated canonical facts from distinct legacy wire values.
    let mut digest = Sha256::new();
    let mut count = 0;
    for status in [
        Status::Other,
        Status::Unavailable,
        Status::Review,
        Status::Other,
        Status::Other,
        Status::Other,
    ] {
        // Match Python itertools.product order (last flag changes fastest).
        for prefix in 0_u8..64 {
            for rich_reason in [false, true, false] {
                for tail in 0_u8..4 {
                    for reach_case in 0..6 {
                        let extension = prefix & 0b000100 != 0;
                        let facts = Facts {
                            status,
                            minimum_block: prefix & 0b100000 != 0,
                            explicit_action: prefix & 0b010000 != 0,
                            native_reason: prefix & 0b001000 != 0,
                            extension,
                            rule: prefix & 0b000010 != 0,
                            risk_classes: prefix & 0b000001 != 0,
                            rich_reason,
                            recovery: tail & 0b10 != 0,
                            recovery_commands: true,
                            alternatives: extension,
                            reach: match reach_case {
                                0 => Reach::Absent,
                                1 => Reach::Unavailable,
                                _ => Reach::Available,
                            },
                            reach_classes: matches!(reach_case, 3 | 5),
                            per_request: matches!(reach_case, 4 | 5),
                            program_names: matches!(reach_case, 4 | 5),
                            explain: tail & 0b01 != 0,
                        };
                        let row = sorted(json!({
                            "facts": &facts,
                            "plan": plan(&facts),
                        }));
                        digest.update(serde_json::to_vec(&row).unwrap());
                        digest.update(b"\n");
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 27_648);
    assert_eq!(
        hex::encode(digest.finalize()),
        "f9a457f72d862e228378fb9664fce1d1e58950e34df66d25928177eea0c83c9d"
    );
}

#[test]
fn request_accepts_only_finite_bound_structural_facts() {
    let facts = Facts {
        status: Status::Unavailable,
        minimum_block: true,
        explicit_action: false,
        native_reason: false,
        extension: false,
        rule: true,
        risk_classes: false,
        rich_reason: true,
        recovery: false,
        recovery_commands: true,
        alternatives: false,
        reach: Reach::Available,
        reach_classes: false,
        per_request: true,
        program_names: false,
        explain: true,
    };
    let request = json!({
        "schema": "guard.command-inspection-presentation.v1",
        "nonce": "0".repeat(32),
        "facts": facts,
    });
    let text = serde_json::to_string(&request).unwrap();
    let reply = inspection_presentation(&text).unwrap();
    assert_eq!(reply["nonce"], request["nonce"]);
    assert_eq!(reply["facts"], request["facts"]);
    assert_eq!(reply["plan"]["result_label"], "unavailable");
    assert_eq!(reply["plan"]["action_label"], "unavailable");
    assert_eq!(reply["plan"]["reach"], json!(["unmodeled"]));
    assert_eq!(
        reply["plan"]["plain"],
        json!([
            "result",
            "command",
            "action",
            "minimum",
            "rule",
            "reason",
            "policy",
            "recovery_commands",
            "reach"
        ])
    );
    for bad in [
        text.replacen("\"status\":", "\"command\":\"private\",\"status\":", 1),
        text.replacen("\"status\":", "\"status\":\"review\",\"status\":", 1),
        text.replace("\"minimum_block\":true", "\"minimum_block\":1"),
        text.replace("\"unavailable\"", "\"unknown\""),
        text.replace(&"0".repeat(32), &"X".repeat(32)),
        " ".repeat(2_049),
    ] {
        assert!(inspection_presentation(&bad).is_err(), "{bad}");
    }
}

fn offer(mode: &str) -> String {
    json!({"schema": DISPLAY_SCHEMA, "nonce": "0".repeat(32), "mode": mode}).to_string()
}

#[test]
fn test_and_unavailable_explain_use_existing_daemon_body_only() {
    let body = json!({
        "status": "review",
        "minimum_action": "block",
        "command": "PRIVATE_COMMAND",
        "classification": {"action_class": "PRIVATE_CLASS", "reason": "PRIVATE_REASON"},
        "extensions": [{"extension_id": "PRIVATE_EXTENSION", "safer_alternatives": ["PRIVATE_ALT"]}],
        "rules": [{"rule_id": "PRIVATE_RULE"}],
        "risk_classes": ["PRIVATE_RISK"],
        "native_decision": {"reason_code": "PRIVATE_CODE"},
    });
    let raw = inspection_body_plan(&offer("test"), body.as_object().unwrap()).unwrap();
    assert!(!raw.contains("PRIVATE"));
    let value: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["nonce"], "0".repeat(32));
    assert_eq!(value["plan"]["border"], "yellow");
    assert_eq!(
        value["plan"]["plain"],
        json!([
            "result",
            "command",
            "action",
            "extension",
            "rule",
            "minimum",
            "reason",
            "policy"
        ])
    );
    assert_eq!(
        value["plan"]["panels"],
        json!(["summary", "command", "reason", "alternatives"])
    );
    assert!(inspection_body_plan(&offer("explain"), body.as_object().unwrap()).is_none());

    let unavailable = json!({
        "status": "native_unavailable",
        "minimum_action": "review",
        "classification": {"recovery": "PRIVATE_RECOVERY", "reason": "PRIVATE_REASON"},
        "readiness": {"recovery_commands": ["PRIVATE_RECOVERY_CMD"]},
    });
    let raw = inspection_body_plan(&offer("explain"), unavailable.as_object().unwrap()).unwrap();
    assert!(!raw.contains("PRIVATE"));
    let value: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["plan"]["border"], "red");
    assert_eq!(
        value["plan"]["panels"],
        json!([
            "summary",
            "command",
            "reason",
            "recovery",
            "recovery_commands",
            "trace"
        ])
    );
    assert_eq!(value["plan"]["reach"], json!([]));

    for invalid in [
        "{}".to_owned(),
        offer("test").replacen('{', "{\"mode\":\"test\",", 1),
        offer("test").replace("\"test\"", "\"unknown\""),
        " ".repeat(2_049),
    ] {
        assert!(inspection_body_plan(&invalid, body.as_object().unwrap()).is_none());
    }
    let mut malformed = body.clone();
    malformed["classification"]["reason"] = json!({"not": "text"});
    assert!(inspection_body_plan(&offer("test"), malformed.as_object().unwrap()).is_none());
    malformed = body;
    malformed["effect_reach"] = json!({"status": "ok"});
    assert!(inspection_body_plan(&offer("test"), malformed.as_object().unwrap()).is_none());
}

#[test]
fn explain_plan_uses_reach_from_the_same_native_result() {
    let mut facts = body_facts(
        json!({
            "status": "review",
            "minimum_action": "block",
            "classification": {"reason": "PRIVATE_REASON"},
        })
        .as_object()
        .unwrap(),
        DisplayMode::Test,
    )
    .unwrap();
    facts.explain = true;
    let request = json!({"schema": DISPLAY_SCHEMA, "nonce": "0".repeat(32), "facts": &facts});
    let reach = json!({
        "mode": "enforced",
        "classes": [{"class": "PRIVATE_CLASS", "tier": "PRIVATE_TIER"}],
        "programs": [{"program": "PRIVATE_PROGRAM", "per_request": true}],
        "per_request": true,
    });
    let raw = inspection_reach_plan(&request.to_string(), reach.as_object().unwrap()).unwrap();
    assert!(!raw.contains("PRIVATE"));
    let value: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["facts"]["reach"], "available");
    assert_eq!(
        value["plan"]["reach"],
        json!(["classes", "unmodeled_named"])
    );
    let mut bad = request;
    bad["facts"]["reach_classes"] = json!(true);
    assert!(inspection_reach_plan(&bad.to_string(), reach.as_object().unwrap()).is_none());
    bad["facts"]["reach_classes"] = json!(false);
    bad["facts"]["explain"] = json!(false);
    assert!(inspection_reach_plan(&bad.to_string(), reach.as_object().unwrap()).is_none());
}

#[test]
fn optional_plan_never_pushes_a_near_limit_legacy_response_over_its_cap() {
    let body = json!({
        "status": "no_match",
        "command": "x".repeat(1024 * 1024 - 8),
    });
    assert!(inspection_body_plan(&offer("test"), body.as_object().unwrap()).is_none());
    let mut facts = body_facts(
        json!({"status": "review"}).as_object().unwrap(),
        DisplayMode::Test,
    )
    .unwrap();
    facts.explain = true;
    let request = json!({"schema": DISPLAY_SCHEMA, "nonce": "0".repeat(32), "facts": facts});
    let reach = json!({
        "classes": [], "programs": [], "per_request": false,
        "mode": "x".repeat(2 * 1024 * 1024 - 8),
    });
    assert!(inspection_reach_plan(&request.to_string(), reach.as_object().unwrap()).is_none());
}

#[test]
fn existing_cloud_pack_reach_adds_only_private_bound_plan() {
    let mut facts = body_facts(
        json!({"status": "review", "minimum_action": "block"})
            .as_object()
            .unwrap(),
        DisplayMode::Test,
    )
    .unwrap();
    facts.explain = true;
    let offer =
        json!({"schema": DISPLAY_SCHEMA, "nonce": "0".repeat(32), "facts": facts}).to_string();
    let base = json!({"op":"reach", "command":"git status"});
    let baseline = crate::cloud_pack_cli::answer(base.to_string().as_bytes());
    assert_eq!(baseline["ok"], true);
    let mut requested = base.clone();
    requested[DISPLAY_OFFER_FIELD] = json!(offer);
    let mut answered = crate::cloud_pack_cli::answer(requested.to_string().as_bytes());
    let plan = answered
        .as_object_mut()
        .unwrap()
        .remove(DISPLAY_PLAN_FIELD)
        .unwrap();
    assert_eq!(answered, baseline);
    let value: Value = serde_json::from_str(plan.as_str().unwrap()).unwrap();
    assert_eq!(value["facts"]["reach"], "available");
    assert_eq!(
        value["plan"]["panels"],
        json!(["summary", "command", "reach", "trace"])
    );
    requested[DISPLAY_OFFER_FIELD] = json!("{}");
    assert_eq!(
        crate::cloud_pack_cli::answer(requested.to_string().as_bytes()),
        baseline
    );
}
