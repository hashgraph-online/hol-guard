//! What a person reads when Guard Cloud decides a request with several packages.

use super::*;

/// The recorded block response, answered for `packages` and a `manager` request.
fn answer(manager: &str, command: &str, packages: Value) -> Value {
    answer_with_config(manager, command, packages, Value::Null)
}

fn answer_with_config(manager: &str, command: &str, packages: Value, config: Value) -> Value {
    let vectors: Value = serde_json::from_str(VECTORS).expect("vectors");
    let mut case = vectors["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["name"] == "cloud_block_response")
        .expect("block case")
        .clone();
    case["artifact"]["metadata"]["package_manager"] = json!(manager);
    case["artifact"]["metadata"]["redacted_command"] = json!(command);
    case["config"] = config;
    let payload = &mut case["network"]["payload"];
    payload["packages"] = packages;
    payload["copy"] = Value::Null;
    evaluate_case(&vectors, &case).expect("evaluation").0
}

fn package(name: &str, decision: &str, fix: Option<&str>) -> Value {
    json!({
        "ecosystem": "npm",
        "name": name,
        "decision": decision,
        "resolvedVersion": "1.0.0",
        "recommendedFixVersion": fix,
        "reasons": [],
    })
}

#[test]
fn an_allowed_package_is_not_called_flagged() {
    let result = answer(
        "npm",
        "npm install",
        json!([
            package("example-allowed", "allow", None),
            package("example-blocked", "block", None),
            package("example-review", "ask", None),
        ]),
    );
    assert_eq!(result["decision"], "block");
    let summary = result["user_copy"]["summary"].as_str().expect("summary");
    assert!(
        summary.contains("Also flagged: example-review."),
        "{summary}"
    );
    assert!(!summary.contains("example-allowed"), "{summary}");
}

#[test]
fn the_fix_uses_the_package_manager_of_the_request() {
    for (manager, expected) in [
        ("npm", "npm install example-blocked@1.0.1"),
        ("pnpm", "pnpm add example-blocked@1.0.1"),
        ("yarn", "yarn add example-blocked@1.0.1"),
        ("bun", "bun add example-blocked@1.0.1"),
    ] {
        let result = answer(
            manager,
            &format!("{manager} install"),
            json!([
                package("example-allowed", "allow", None),
                package("example-blocked", "block", Some("1.0.1")),
            ]),
        );
        assert_eq!(result["decision"], "block", "{manager}");
        assert_eq!(result["user_copy"]["next_step"], expected, "{manager}");
        // Saved approvals and evidence ids are derived from these entries, so
        // the package manager must not appear in them.
        for entry in result["packages"].as_array().expect("packages") {
            assert!(entry.get("packageManager").is_none(), "{entry}");
        }
    }
}

#[test]
fn the_fix_keeps_the_package_manager_when_review_settings_rebuild_the_message() {
    let result = answer_with_config(
        "pnpm",
        "pnpm install",
        json!([
            package("example-allowed", "allow", None),
            package("example-blocked", "block", Some("1.0.1")),
        ]),
        json!("[risk_actions]\npackage_install = \"require-reapproval\"\n"),
    );
    // The setting raised the allowed package, so the message was rebuilt.
    let raised = result["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .find(|entry| entry["name"] == "example-allowed")
        .expect("raised package");
    assert_eq!(raised["decision"], "ask");
    assert_eq!(
        result["user_copy"]["next_step"],
        "pnpm add example-blocked@1.0.1"
    );
    let summary = result["user_copy"]["summary"].as_str().expect("summary");
    assert!(
        summary.contains("Also flagged: example-allowed."),
        "{summary}"
    );
}
