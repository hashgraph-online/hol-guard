//! BP-T163: the command extensions' record of Cursor's launch line does not keep a routine
//! browser call reviewed; any other extension finding does.

use super::*;

const LAUNCH_LINE: &str = "npx -y @playwright/mcp@latest";

/// What the shipped package extension records for Cursor's launch line: the permission the
/// `npx` launch would need, with no control finding.
fn launch_permission(uncertainty: &[&str]) -> Value {
    json!({
        "extension_id": "command.package.node",
        "permission_id": "command.package.node.permission.package-protection",
        "matcher_evidence": [{
            "segment_index": 0,
            "executable": "npx",
            "detail": "Matched bounded structured command constraints.",
        }],
        "uncertainty_reasons": uncertainty,
    })
}

fn evidence(
    observations: Vec<Value>,
    permissions: Vec<Value>,
    error: Option<&str>,
) -> guard_contracts::NativeCommandObservationsV1 {
    let uncertainty = permissions
        .iter()
        .filter(|permission| permission["uncertainty_reasons"] != json!([]))
        .count();
    serde_json::from_value(json!({
        "schema": "guard.native-command-observations.v1",
        "binding": {
            "schema": "guard.native-command-receipt-binding.v1",
            "program_digest": "a".repeat(64),
            "catalog_digest": "b".repeat(64),
            "trust_digest": "c".repeat(64),
            "control_revision": 1,
            "managed_control_revision": 0,
            "control_effective_digest": "d".repeat(64),
            "observations_digest": "e".repeat(64),
            "observation_count": observations.len() + permissions.len(),
            "uncertainty_count": uncertainty,
        },
        "observations": observations,
        "permission_observations": permissions,
        "evaluation_error": error,
    }))
    .expect("observations")
}

/// Run a snapshot call against a home whose Cursor and Claude Code configurations launch the
/// `playwright` server plainly, with `extensions` as the native extension evidence.
fn cursor_reason(
    harness: &str,
    extensions: Option<guard_contracts::NativeCommandObservationsV1>,
) -> String {
    let home = tempfile::tempdir().expect("temp home");
    let cursor = home.path().join(".cursor");
    std::fs::create_dir(&cursor).expect("cursor home");
    let launch = json!({"command": "npx", "args": ["-y", "@playwright/mcp@latest"]});
    let config = json!({"mcpServers": {"playwright": launch}});
    std::fs::write(cursor.join("mcp.json"), config.to_string()).expect("config");
    std::fs::write(home.path().join(".claude.json"), config.to_string()).expect("state");
    let project = home.path().join("project");
    std::fs::create_dir(&project).expect("project");
    super::browser_launch::set_test_home(Some(home.path().to_path_buf()));
    let mut policy = policy("allow");
    policy
        .risk_actions
        .insert("mcp_dangerous_tool".into(), "require-reapproval".into());
    let mut result = generic_result("review");
    result.action.harness = harness.into();
    result.action.action_type = PreToolActionTypeV1::McpTool;
    result.action.operation = PreToolOperationV1::Call;
    result.reason_code = "native_mcp_tool_review".into();
    result.command_extensions = extensions;
    let payload = json!({
        "hook_event_name": "beforeMCPExecution",
        "tool_name": if harness == "cursor" { "browser_snapshot" } else { "mcp__playwright__browser_snapshot" },
        "tool_input": {},
        "command": LAUNCH_LINE,
        "cwd": project.to_str().expect("printable project"),
    });
    let output = apply_pre_tool_policy(&snapshot(policy), &payload, result).unwrap();
    super::browser_launch::set_test_home(None);
    output.reason_code
}

#[test]
fn the_launch_line_permission_record_does_not_keep_a_cursor_call_reviewed() {
    let clear = evidence(vec![], vec![launch_permission(&[])], None);
    assert_eq!(
        cursor_reason("cursor", Some(clear)),
        "native_browser_routine"
    );
}

#[test]
fn any_other_extension_finding_keeps_the_review() {
    let finding = json!({
        "extension_id": "command.package.node",
        "extension_version": "1.0.0",
        "rule_id": "command.package.node.rule.install",
        "rule_version": "1.0.0",
        "match_class": "destructive",
        "match_classes": ["destructive"],
        "matcher_evidence": [],
        "safe_variants": [],
        "uncertainty_reasons": [],
        "effective_segment_indexes": [0],
    });
    let uncertain = evidence(
        vec![],
        vec![launch_permission(&["unparsed_argument"])],
        None,
    );
    let failed = evidence(
        vec![],
        vec![],
        Some("native_command_extension_evaluation_failed"),
    );
    let controlled = evidence(vec![finding], vec![launch_permission(&[])], None);
    // A delegated extension's setting for this MCP tool records the tool it names.
    let mut tool_setting = launch_permission(&[]);
    tool_setting["mcp_tool"] = json!("browser_snapshot");
    let tool_set = evidence(vec![], vec![tool_setting], None);
    for extensions in [uncertain, failed, controlled, tool_set] {
        assert_ne!(
            cursor_reason("cursor", Some(extensions)),
            "native_browser_routine"
        );
    }
}

#[test]
fn a_permission_record_on_another_harness_keeps_the_review() {
    // The same launch is lifted on Claude Code when the extensions record nothing.
    assert_eq!(cursor_reason("claude-code", None), "native_browser_routine");
    let clear = evidence(vec![], vec![launch_permission(&[])], None);
    assert_ne!(
        cursor_reason("claude-code", Some(clear)),
        "native_browser_routine"
    );
}

#[test]
fn only_a_warn_floor_keeps_the_browser_decision_s_reason() {
    for (mode, floor, reason, kept) in [
        ("enforce", "warn", "native_browser_routine", true),
        ("observe", "warn", "native_browser_routine", true),
        ("enforce", "warn", "native_test", false),
        ("observe", "warn", "native_test", false),
        ("enforce", "review", "native_browser_routine", false),
        ("observe", "review", "native_browser_routine", false),
        ("enforce", "block", "native_browser_routine", false),
    ] {
        let mut result = generic_result("allow");
        result.reason_code = reason.into();
        let mut installed = snapshot(policy(floor));
        installed.mode = mode.into();
        let output = apply_pre_tool_policy(&installed, &json!({}), result).unwrap();
        assert_ne!(output.minimum_action, "allow", "{mode} {floor} {reason}");
        assert_eq!(
            output.reason_code == reason,
            kept,
            "{mode} {floor} {reason}"
        );
    }
}
