//! What a person reads when Guard Cloud decides a request with several packages.

use super::*;

/// The recorded block response, answered for `packages` and a `manager` request.
fn answer(manager: &str, command: &str, packages: Value) -> Value {
    answer_with_config(manager, command, packages, Value::Null)
}

fn answer_with_config(manager: &str, command: &str, packages: Value, config: Value) -> Value {
    answer_with_config_and_reasons(manager, command, packages, config, None)
}

fn answer_with_config_and_reasons(
    manager: &str,
    command: &str,
    packages: Value,
    config: Value,
    reasons: Option<Value>,
) -> Value {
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
    if let Some(reasons) = reasons {
        payload["reasons"] = reasons;
    }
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

fn cloud_reason(code: &str) -> Value {
    json!({
        "code": code,
        "message": "Synthetic package advisory",
        "severity": "high",
        "source": "ghsa",
    })
}

fn uv_package(name: &str, decision: &str) -> Value {
    json!({
        "ecosystem": "pypi",
        "name": name,
        "decision": decision,
        "resolvedVersion": "1.0",
        "recommendedFixVersion": "2.0",
        "namespace": null,
        "advisoryIds": ["GHSA-synthetic"],
        "sourceKeys": ["ghsa"],
        "sourceStale": false,
        "status": "known",
        "reasons": [cloud_reason("upgrade_required")],
    })
}

#[test]
fn uv_cloud_fallback_requires_explicit_raw_transitive_evidence() {
    let command = "uv pip install parent ; uv pip install other";
    let expected = Some("uv pip install example==2.0");
    for (direct, path, normalized_direct, wanted) in [
        (
            Some(json!(false)),
            Some(json!("parent/example")),
            false,
            expected,
        ),
        (Some(json!(false)), None, false, expected),
        (None, Some(json!("parent/example")), false, None),
        (
            Some(json!("false")),
            Some(json!("parent/example")),
            false,
            None,
        ),
        (Some(json!(true)), Some(json!("parent/example")), true, None),
        (None, None, true, None),
        (Some(json!(false)), Some(json!({"bad": true})), false, None),
    ] {
        let mut raw = uv_package("example", "block");
        if let Some(value) = direct {
            raw["direct"] = value;
        }
        if let Some(value) = path {
            raw["dependencyPath"] = value;
        }
        let result = answer("uv", command, json!([raw]));
        assert_eq!(result["decision"], "block");
        assert_eq!(result["packages"][0]["direct"], normalized_direct);
        assert_eq!(result["user_copy"]["next_step"].as_str(), wanted);
        assert!(result["packages"][0].get("uvCloudCopyFacts").is_none());
    }
}

#[test]
fn uv_cloud_copy_rejects_raw_source_fields_even_for_a_named_package() {
    let command = "uv pip install example";
    let baseline = answer("uv", command, json!([uv_package("example", "block")]));
    let expected = "uv pip install example==2.0";
    assert_eq!(baseline["user_copy"]["next_step"], expected);
    assert!(!baseline["evidence_ids"].as_array().unwrap().is_empty());
    for (field, value) in [
        ("alias", json!("other")),
        ("alias", json!(false)),
        ("namespace", json!("other")),
        ("sourceIdentity", json!("external")),
        ("sourceRepository", json!("https://example.invalid/source")),
        ("sourceRevisionKind", json!("branch")),
        ("sourceUrl", json!("https://example.invalid/archive")),
        ("sourceKind", json!({"unknown": true})),
        ("source_kind", json!("archive")),
        ("sourceKeys", json!({"unknown": true})),
        ("sourceKeys", json!([false])),
        ("sourceStale", json!("false")),
        ("futureSourceConstraint", json!(true)),
        (
            "uvCloudCopyFacts",
            json!({"sourceFree": true, "explicitTransitive": true}),
        ),
    ] {
        let mut raw = uv_package("example", "block");
        raw[field] = value;
        let result = answer("uv", command, json!([raw]));
        assert_eq!(result["decision"], "block", "{field}");
        assert!(result["user_copy"]["next_step"].is_null(), "{field}");
        assert!(result["packages"][0].get("uvCloudCopyFacts").is_none());
        assert!(result.get("fix_context").is_none());
        if field != "namespace" {
            assert_eq!(result["packages"], baseline["packages"], "{field}");
            assert_eq!(result["evidence_ids"], baseline["evidence_ids"], "{field}");
        }
    }
    let mut raw = uv_package("example", "block");
    raw["alias"] = Value::Null;
    raw["sourceUrl"] = Value::Null;
    let result = answer("uv", command, json!([raw]));
    assert_eq!(result["user_copy"]["next_step"], expected);
}

#[test]
fn uv_cloud_copy_provenance_follows_the_stable_deciding_package() {
    let command = "uv pip install example";
    let clean = uv_package("example", "block");
    let mut source = clean.clone();
    source["sourceIdentity"] = json!("external");
    let first = answer("uv", command, json!([source.clone(), clean.clone()]));
    assert!(first["user_copy"]["next_step"].is_null());
    let second = answer("uv", command, json!([clean.clone(), source]));
    assert_eq!(
        second["user_copy"]["next_step"],
        "uv pip install example==2.0"
    );
    assert_eq!(first["packages"], second["packages"]);

    let mut allowed = uv_package("other", "allow");
    allowed["sourceIdentity"] = json!("unrelated");
    let result = answer("uv", command, json!([allowed, clean]));
    assert_eq!(
        result["user_copy"]["next_step"],
        "uv pip install example==2.0"
    );
}

#[test]
fn uv_cloud_copy_rebuild_cannot_manufacture_an_omitted_hint() {
    let mut raw = uv_package("example", "block");
    raw["sourceIdentity"] = json!("external");
    let result = answer_with_config(
        "uv",
        "uv pip install example",
        json!([uv_package("other", "allow"), raw]),
        json!("[risk_actions]\npackage_install = \"require-reapproval\"\n"),
    );
    assert!(result["user_copy"]["next_step"].is_null());
}

#[test]
fn cloud_copy_facts_leave_other_managers_unchanged() {
    let mut raw = package("example", "block", Some("2.0.0"));
    raw["sourceIdentity"] = json!("external");
    raw["uvCloudCopyFacts"] = json!({"sourceFree": false, "explicitTransitive": false});
    let result = answer("npm", "npm install example", json!([raw]));
    assert_eq!(
        result["user_copy"]["next_step"],
        "npm install example@2.0.0"
    );
    assert!(result["packages"][0].get("uvCloudCopyFacts").is_none());
}

#[test]
fn uv_cloud_copy_refuses_source_and_unknown_raw_reason_rows() {
    let command = "uv pip install example";
    let clean = uv_package("example", "block");
    let mut rows = vec![
        Value::Null,
        json!({"code": "known_advisory"}),
        json!([false]),
        json!([{"code": false}]),
        json!([{"code": "known_advisory", "source": false}]),
        json!([{"code": "known_advisory", "sourceConstraint": "unknown"}]),
    ];
    rows.extend(
        [
            "insecure_source_url",
            "external_tarball_source",
            "git_dependency_source",
            "external_archive_inspection_incomplete",
            "unknown_source_risk",
        ]
        .into_iter()
        .map(|code| json!([cloud_reason(code)])),
    );
    for reasons in rows {
        let mut raw = clean.clone();
        raw["reasons"] = reasons.clone();
        let package_result = answer("uv", command, json!([raw]));
        assert_eq!(package_result["decision"], "block");
        assert!(
            package_result["user_copy"]["next_step"].is_null(),
            "{reasons}"
        );
        let top_result = answer_with_config_and_reasons(
            "uv",
            command,
            json!([clean.clone()]),
            Value::Null,
            Some(reasons.clone()),
        );
        assert_eq!(top_result["decision"], "block");
        assert!(top_result["user_copy"]["next_step"].is_null(), "{reasons}");
    }
    let mut missing = clean.clone();
    missing.as_object_mut().unwrap().remove("reasons");
    assert!(answer("uv", command, json!([missing]))["user_copy"]["next_step"].is_null());
    let result = answer_with_config_and_reasons(
        "uv",
        command,
        json!([clean]),
        Value::Null,
        Some(json!([cloud_reason("known_advisory")])),
    );
    assert_eq!(
        result["user_copy"]["next_step"],
        "uv pip install example==2.0"
    );
}

#[test]
fn uv_cloud_copy_rebuild_keeps_an_unchanged_primary_witness() {
    let command = "uv pip install example";
    let packages = json!([uv_package("other", "allow"), uv_package("example", "block"),]);
    let initial = answer("uv", command, packages.clone());
    assert_eq!(
        initial["user_copy"]["next_step"],
        "uv pip install example==2.0"
    );
    let rebuilt = answer_with_config(
        "uv",
        command,
        packages,
        json!("[risk_actions]\npackage_install = \"require-reapproval\"\n"),
    );
    let raised = rebuilt["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "other")
        .unwrap();
    assert_eq!(raised["decision"], "ask");
    assert_eq!(rebuilt["decision"], initial["decision"]);
    assert_eq!(
        rebuilt["user_copy"]["next_step"],
        initial["user_copy"]["next_step"]
    );
    assert!(
        rebuilt["user_copy"]["harness_message"]
            .as_str()
            .unwrap()
            .contains("uv pip install example==2.0")
    );
    assert!(rebuilt.get("uv_copy_witness").is_none());
}

#[test]
fn uv_cloud_copy_rebuild_refuses_a_changed_primary() {
    let command = "uv pip install example";
    let packages = json!([uv_package("other", "allow"), uv_package("example", "warn")]);
    let initial = answer("uv", command, packages.clone());
    assert_eq!(
        initial["user_copy"]["next_step"],
        "uv pip install example==2.0"
    );
    let rebuilt = answer_with_config(
        "uv",
        command,
        packages,
        json!("[risk_actions]\npackage_install = \"block\"\n"),
    );
    assert_eq!(rebuilt["decision"], "block");
    assert_eq!(rebuilt["packages"][0]["name"], "example");
    assert_eq!(rebuilt["packages"][0]["decision"], "block");
    assert!(rebuilt["user_copy"]["next_step"].is_null());
}

#[test]
fn uv_cloud_copy_accepts_only_typed_policy_attribution() {
    let command = "uv pip install example";
    let mut raw = uv_package("example", "block");
    let rule = json!({"code": "policy_rule_match", "policyRuleId": "default-pypi-high-block"});
    raw["reasons"] = json!([
        cloud_reason("upgrade_required"),
        rule.clone(),
        {"code": "package_signal_severity", "source": "package_signals", "severity": "high"}
    ]);
    let result = answer("uv", command, json!([raw.clone()]));
    assert_eq!(result["decision"], "block");
    assert_eq!(result["matched_rule_id"], "default-pypi-high-block");
    assert_eq!(
        result["user_copy"]["next_step"],
        "uv pip install example==2.0"
    );

    let rebuilt = answer_with_config(
        "uv",
        command,
        json!([uv_package("other", "allow"), raw]),
        json!("[risk_actions]\npackage_install = \"require-reapproval\"\n"),
    );
    assert_eq!(rebuilt["matched_rule_id"], "default-pypi-high-block");
    assert_eq!(
        rebuilt["user_copy"]["next_step"],
        "uv pip install example==2.0"
    );
    assert_eq!(rebuilt["packages"][1]["decision"], "ask");

    let clean = uv_package("example", "block");
    let top = answer_with_config_and_reasons(
        "uv",
        command,
        json!([clean.clone()]),
        Value::Null,
        Some(json!([rule])),
    );
    assert_eq!(top["matched_rule_id"], "default-pypi-high-block");
    assert_eq!(
        top["user_copy"]["next_step"],
        "uv pip install example==2.0"
    );

    for reason in [
        json!({"code": "policy_rule_match", "policyRuleId": null}),
        json!({"code": "policy_rule_match", "policyRuleId": ""}),
        json!({"code": "policy_rule_match", "policyRuleId": 7}),
        json!({"code": "policy_rule_match"}),
        json!({"code": "known_advisory", "policyRuleId": "wrong-code"}),
        json!({
            "code": "policy_rule_match",
            "policyRuleId": "rule",
            "sourceUrl": "https://example.invalid"
        }),
        json!({"code": "package_signal_severity", "source": "unknown"}),
    ] {
        let mut package = clean.clone();
        package["reasons"] = json!([reason.clone()]);
        let result = answer("uv", command, json!([package]));
        assert_eq!(result["decision"], "block");
        assert!(result["user_copy"]["next_step"].is_null(), "{reason}");
        let result = answer_with_config_and_reasons(
            "uv",
            command,
            json!([clean.clone()]),
            Value::Null,
            Some(json!([reason.clone()])),
        );
        assert_eq!(result["decision"], "block");
        assert!(result["user_copy"]["next_step"].is_null(), "{reason}");
    }
}
