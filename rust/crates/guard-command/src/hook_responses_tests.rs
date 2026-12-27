use super::*;

const VECTORS: &str = include_str!("../testdata/hook_response_vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("vectors parse")
}

fn str_of<'a>(case: &'a Value, key: &str) -> &'a str {
    case[key].as_str().unwrap_or_default()
}

fn obj(value: &Value) -> Object {
    value.as_object().cloned().unwrap_or_default()
}

fn check(category: &str, mut render: impl FnMut(&Value) -> Object) {
    let vectors = vectors();
    let cases = vectors[category].as_array().expect("category present");
    assert!(!cases.is_empty(), "{category} has vectors");
    for case in cases {
        let rendered = Value::Object(render(case));
        assert_eq!(rendered, case["expected"], "{category}: {case}");
    }
}

#[test]
fn pre_tool_matches_recorded_vectors() {
    check("pre_tool", |case| {
        pre_tool(str_of(case, "harness"), &obj(&case["response"]))
    });
}

#[test]
fn review_matches_recorded_vectors() {
    check("pre_tool_review", |case| {
        let approval = case["approval"].as_object();
        pre_tool_review(
            str_of(case, "harness"),
            &obj(&case["response"]),
            approval,
            case["linked_reason"].as_str(),
        )
    });
}

#[test]
fn prompt_matches_recorded_vectors() {
    check("prompt", |case| {
        prompt(str_of(case, "harness"), &obj(&case["response"]))
    });
}

#[test]
fn post_tool_matches_recorded_vectors() {
    check("post_tool", |case| {
        post_tool(str_of(case, "harness"), &obj(&case["response"]))
    });
}

#[test]
fn post_tool_block_matches_recorded_vectors() {
    check("post_tool_native_block", |case| {
        post_tool_block(
            case["reason"].as_str().unwrap_or(POST_BLOCK_REASON),
            case["reason_code"].as_str().unwrap_or("fast_path_block"),
        )
    });
}

#[test]
fn lifecycle_matches_recorded_vectors() {
    check("observe_lifecycle", |case| {
        observe_lifecycle(
            &canonical_hook_harness(str_of(case, "harness")),
            str_of(case, "event"),
            str_of(case, "reason_code"),
        )
    });
}

#[test]
fn recording_only_pre_tool_matches_recorded_vectors() {
    check("recording_only_pre_tool", |case| {
        recording_only_pre_tool(
            str_of(case, "harness"),
            str_of(case, "reason_code"),
            str_of(case, "reason"),
        )
    });
}

#[test]
fn edge_dispatch_routes_each_event_and_watch_posture() {
    let allow = json!({
        "decision": "allow", "minimum_action": "allow", "reason_code": "ok", "reason": "fine",
    });
    let review = json!({
        "decision": "deny", "minimum_action": "review", "reason_code": "rc", "reason": "pause",
    });
    let render = |event: &str, result: &Value, watch: bool| {
        Value::Object(render_edge_response("codex", event, result, watch).expect("rendered"))
    };
    assert_eq!(
        render("PreToolUse", &allow, true)["hookSpecificOutput"]["permissionDecision"],
        "allow"
    );
    assert_eq!(
        render("PreToolUse", &review, false)["policy_action"],
        "review"
    );
    let watched = render("PreToolUse", &review, true);
    assert_eq!(watched["policy_action"], "warn");
    assert_eq!(watched["hookSpecificOutput"]["permissionDecision"], "allow");
    assert_eq!(
        render("UserPromptSubmit", &review, true)["reason_code"],
        "watch_recording_only"
    );
    assert_eq!(
        render("UserPromptSubmit", &review, false)["decision"],
        "block"
    );
    assert!(render_edge_response("codex", "SessionStart", &allow, false).is_none());
    assert!(render_edge_response("codex", "PreToolUse", &json!("x"), false).is_none());
}

#[test]
fn a_warn_floor_over_a_routine_browser_call_renders_no_text() {
    let response = obj(&json!({
        "decision": "allow",
        "minimum_action": "warn",
        "policy_action": "warn",
        "reason": "routine page work",
        "reason_code": "native_browser_routine",
    }));
    for harness in ["claude-code", "codex", "omp", "pi"] {
        let text = Value::Object(pre_tool(harness, &response)).to_string();
        assert!(!text.contains("routine page work"), "{harness}: {text}");
        assert!(!text.contains("\"notice\""), "{harness}: {text}");
    }
}

#[test]
fn post_tool_policy_floor_warning_on_a_proven_allow_renders_no_text() {
    let response = obj(&json!({
        "decision": "allow",
        "model_output_action": "allow_original",
        "policy_action": "warn",
        "reason_code": "native_policy_warning",
        "notice": "none",
    }));
    for harness in [
        "claude-code",
        "codex",
        "zcode",
        "omp",
        "pi",
        "grok",
        "cursor",
    ] {
        let rendered = Value::Object(post_tool(harness, &response));
        assert_eq!(rendered["policy_action"], "warn", "{harness}");
        let text = rendered.to_string();
        assert!(
            !text.contains("permissionDecisionReason"),
            "{harness}: {text}"
        );
        assert!(
            !text.contains("\"notice\":\"warning\""),
            "{harness}: {text}"
        );
    }
}

#[test]
fn every_watched_ecosystems_package_permission_keeps_the_containment_receipt() {
    let response = |extension: &str| {
        obj(&json!({
            "schema": "guard-pre-tool-result.v1",
            "authority": "rust",
            "decision": "deny",
            "minimum_action": "sandbox-required",
            "policy_action": "sandbox-required",
            "reason_code": "native_workspace_containment_required",
            "reason": "protected",
            "command_extensions": {
                "binding": {"uncertainty_count": 0, "observations_digest": "sha256:fixture"},
                "evaluation_error": null,
                "observations": [],
                "permission_observations": [{
                    "extension_id": extension,
                    "permission_id": format!("{extension}.permission.package-protection"),
                    "uncertainty_reasons": [],
                }],
            },
        }))
    };
    // The firewall marks which ecosystem's manager ran, not a risk the run
    // carries, so a local verb below any of them reaches the sandbox.
    for extension in ["command.package.node", "command.package.python"] {
        for harness in ["zcode", "omp", "codex", "cursor"] {
            let rendered = pre_tool(harness, &response(extension));
            assert_eq!(
                rendered.get("required_execution_profile"),
                Some(&json!("workspace-contained-v1")),
                "{harness}: {extension}"
            );
            assert_eq!(
                rendered.get("command_binding_digest"),
                Some(&json!("sha256:fixture")),
                "{harness}: {extension}"
            );
        }
    }
    // An extension the firewall does not own says nothing about the verb, so
    // the verdict stays an ordinary block.
    let rendered = pre_tool("zcode", &response("command.network.egress"));
    assert_eq!(rendered.get("required_execution_profile"), None);
    assert_eq!(rendered.get("policy_action"), Some(&json!("block")));
}

#[test]
fn cursor_sink_reauthorization_reads_the_containment_receipt() {
    // `execute-contained-test --harness cursor` asks again under the Cursor
    // harness and runs only on a receipt carrying these fields; an ordinary
    // block here failed every Cursor sink run closed.
    let verdict = obj(&json!({
        "schema": "guard-pre-tool-result.v1",
        "authority": "rust",
        "decision": "deny",
        "minimum_action": "sandbox-required",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "reason": "protected",
        "command_extensions": {
            "binding": {"uncertainty_count": 0, "observations_digest": "sha256:fixture"},
            "evaluation_error": null,
            "observations": [],
            "permission_observations": [{
                "extension_id": "command.package.node",
                "permission_id": "command.package.node.permission.package-protection",
                "uncertainty_reasons": [],
            }],
        },
    }));
    let rendered = pre_tool("cursor", &verdict);
    assert_eq!(rendered.get("decision"), Some(&json!("deny")));
    assert_eq!(
        rendered.get("policy_action"),
        Some(&json!("sandbox-required"))
    );
    assert_eq!(
        rendered.get("required_execution_profile"),
        Some(&json!("workspace-contained-v1"))
    );
    assert_eq!(
        rendered.get("command_binding_digest"),
        Some(&json!("sha256:fixture"))
    );
    // Cursor's bridge still reads a denial from the same answer.
    assert_eq!(
        rendered["hookSpecificOutput"]["permissionDecision"],
        json!("deny")
    );
}

#[test]
fn opencode_renders_the_containment_receipt_its_plugin_routes_from() {
    // Guard's OpenCode plugin runs a contained call in the sink only when the
    // edge rewrites this receipt, and the sink re-authorizes against it under
    // the OpenCode harness. An ordinary block here kept every OpenCode call
    // out of the sink.
    let verdict = obj(&json!({
        "schema": "guard-pre-tool-result.v1",
        "authority": "rust",
        "decision": "deny",
        "minimum_action": "sandbox-required",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "reason": "protected",
        "command_extensions": {
            "binding": {"uncertainty_count": 0, "observations_digest": "sha256:fixture"},
            "evaluation_error": null,
            "observations": [],
            "permission_observations": [],
        },
    }));
    let rendered = pre_tool("opencode", &verdict);
    assert_eq!(rendered.get("decision"), Some(&json!("deny")));
    assert_eq!(
        rendered.get("policy_action"),
        Some(&json!("sandbox-required"))
    );
    assert_eq!(
        rendered.get("required_execution_profile"),
        Some(&json!("workspace-contained-v1"))
    );
    assert_eq!(
        rendered["hookSpecificOutput"]["permissionDecision"],
        json!("deny")
    );
}

#[test]
fn bun_eval_package_permission_keeps_the_node_eval_receipt() {
    let response = |reason_code: &str| {
        obj(&json!({
            "schema": "guard-pre-tool-result.v1",
            "authority": "rust",
            "decision": "deny",
            "minimum_action": "sandbox-required",
            "policy_action": "sandbox-required",
            "reason_code": reason_code,
            "reason": "protected",
            "command_extensions": {
                "binding": {"uncertainty_count": 0},
                "evaluation_error": null,
                "observations": [],
                "permission_observations": [{
                    "extension_id": "command.package.node",
                    "permission_id": "command.package.node.permission.package-protection",
                    "uncertainty_reasons": [],
                }],
            },
        }))
    };
    let rendered = pre_tool(
        "zcode",
        &response("native_bun_eval_readonly_containment_required"),
    );
    assert_eq!(
        rendered.get("required_execution_profile"),
        Some(&json!("node-eval-readonly-v1"))
    );
    assert_eq!(
        rendered.get("reason_code"),
        Some(&json!("native_bun_eval_readonly_containment_required"))
    );
    // `node -e` and Python evaluation never run a package-manager image, so
    // the permission keeps them blocked.
    for (harness, reason) in [
        ("zcode", "native_node_eval_readonly_containment_required"),
        ("omp", "native_node_eval_readonly_containment_required"),
        ("zcode", "native_python_eval_readonly_containment_required"),
    ] {
        let rendered = pre_tool(harness, &response(reason));
        assert_eq!(rendered.get("required_execution_profile"), None, "{reason}");
        assert_eq!(
            rendered.get("policy_action"),
            Some(&json!("block")),
            "{reason}"
        );
    }
}

#[test]
fn bun_test_package_permission_keeps_the_node_test_receipt() {
    // `bun test` runs Bun's own runner, so the package firewall records the
    // image the way it does for `bun -e`. The receipt has to survive that
    // permission, or every harness falls back to a bare deny and the
    // contained route is never offered.
    let response = |permissions: Value| {
        obj(&json!({
            "schema": "guard-pre-tool-result.v1",
            "authority": "rust",
            "decision": "deny",
            "minimum_action": "sandbox-required",
            "policy_action": "sandbox-required",
            "reason_code": "native_node_test_readonly_containment_required",
            "reason": "protected",
            "command_extensions": {
                "binding": {"uncertainty_count": 0},
                "evaluation_error": null,
                "observations": [],
                "permission_observations": permissions,
            },
        }))
    };
    let permission = json!([{
        "extension_id": "command.package.node",
        "permission_id": "command.package.node.permission.package-protection",
        "uncertainty_reasons": [],
    }]);
    for harness in ["zcode", "claude-code", "omp"] {
        let rendered = pre_tool(harness, &response(permission.clone()));
        assert_eq!(
            rendered.get("required_execution_profile"),
            Some(&json!("node-test-readonly-v1")),
            "{harness}"
        );
        assert_eq!(
            rendered.get("policy_action"),
            Some(&json!("sandbox-required")),
            "{harness}"
        );
    }
    // `node --test` reaches the same profile with no permission list, which
    // the empty-list path already carried.
    let rendered = pre_tool("zcode", &response(json!([])));
    assert_eq!(
        rendered.get("required_execution_profile"),
        Some(&json!("node-test-readonly-v1"))
    );
}

/// A command whose check ran out of time enters the sandbox with the error
/// still on record; the receipt must render, or the harness sees a block no
/// approval can clear. The error renders a receipt only under that reason.
#[test]
fn an_unfinished_entry_renders_a_workspace_receipt() {
    let verdict = |reason: &str| {
        obj(&json!({
            "schema": "guard-pre-tool-result.v1",
            "authority": "rust",
            "decision": "deny",
            "minimum_action": "sandbox-required",
            "policy_action": "sandbox-required",
            "reason_code": "native_workspace_containment_required",
            "reason": reason,
            "command_extensions": {
                "binding": {"uncertainty_count": 1, "observations_digest": "sha256:partial"},
                "evaluation_error": "native_command_evaluation_failed",
                "observations": [],
                "permission_observations": [],
            },
        }))
    };
    for harness in ["omp", "claude-code", "cursor"] {
        let late = pre_tool(
            harness,
            &verdict(crate::contained_entry::UNFINISHED_ENTRY_REASON),
        );
        assert_eq!(
            late.get("required_execution_profile"),
            Some(&json!("workspace-contained-v1")),
            "{harness}"
        );
        assert_eq!(
            late.get("reason"),
            Some(&json!(crate::contained_entry::UNFINISHED_ENTRY_REASON)),
            "{harness}"
        );
        let other = pre_tool(harness, &verdict("protected"));
        assert_eq!(other.get("required_execution_profile"), None, "{harness}");
    }
}
