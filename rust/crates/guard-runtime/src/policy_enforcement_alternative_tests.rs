use super::super::alternative::{name_alternative, RENAME_MARKER_NOTICE};
use super::*;

const RENAME: &str = "*** Begin Patch\n*** Update File: services/thumbs.toml\n\
*** Move to: services/previews.toml\n@@\n-name = \"thumbs\"\n+name = \"previews\"\n*** End Patch";
const PLAIN: &str = "*** Begin Patch\n*** Update File: services/thumbs.toml\n@@\n\
-name = \"thumbs\"\n+name = \"previews\"\n+note = \"*** Move to: elsewhere\"\n*** End Patch";

fn patch(key: &str, text: &str) -> Value {
    json!({"tool_name": "apply_patch", "tool_input": {key: text}})
}

fn stopped(reason_code: &str) -> PreToolResultV1 {
    let mut result = generic_result("review");
    result.action.action_type = PreToolActionTypeV1::FileWrite;
    result.action.operation = PreToolOperationV1::Write;
    result.reason_code = reason_code.into();
    result.reason = "original text.".into();
    result
}

/// A marker adds factual context on ordinary review, without replacing
/// the underlying explanation, verdict or approval fields.
fn assert_notice_only(mut after: PreToolResultV1, before: PreToolResultV1) {
    assert_eq!(
        after.reason,
        format!("{} {RENAME_MARKER_NOTICE}", before.reason)
    );
    after.reason = before.reason.clone();
    assert_eq!(
        serde_json::to_value(after).unwrap(),
        serde_json::to_value(before).unwrap()
    );
}

#[test]
fn a_stopped_rename_marker_keeps_the_underlying_explanation() {
    let mut persistence = policy("allow");
    persistence
        .risk_actions
        .insert("persistence".into(), "require-reapproval".into());
    let installed = snapshot(persistence);
    let mut held = stopped("native_test");
    held.action.action_type = PreToolActionTypeV1::ProcessService;
    let before = apply_pre_tool_policy(&installed, &patch("command", PLAIN), held.clone()).unwrap();
    let after = apply_pre_tool_policy(&installed, &patch("command", RENAME), held).unwrap();
    assert_eq!(after.reason_code, "native_policy_reapproval_required");
    assert_eq!(after.minimum_action, "require-reapproval");
    assert_eq!(after.decision, "deny");
    assert_notice_only(after, before);

    for key in ["command", "input", "patch"] {
        let installed = snapshot(policy("allow"));
        let stopped = stopped("native_command_review_required");
        let before =
            apply_pre_tool_policy(&installed, &patch(key, PLAIN), stopped.clone()).unwrap();
        let after = apply_pre_tool_policy(&installed, &patch(key, RENAME), stopped).unwrap();
        assert_eq!(before.reason, "original text.");
        assert_notice_only(after, before);
    }
}

#[test]
fn an_evaluator_failure_keeps_its_exact_explanation() {
    for key in ["command", "input", "patch"] {
        for floor in ["review", "block"] {
            let mut before = stopped("native_command_extension_evaluation_failed");
            before.minimum_action = floor.into();
            before.policy_action = floor.into();
            before.reason = "The evaluator could not finish. Keep the request stopped.".into();
            let mut after = before.clone();
            name_alternative(&mut after, None, &patch(key, RENAME));
            assert_eq!(
                serde_json::to_value(after).unwrap(),
                serde_json::to_value(before).unwrap(),
                "{key} {floor}"
            );
        }
    }
    let installed = snapshot(policy("allow"));
    let stopped = stopped("native_command_extension_evaluation_failed");
    let before =
        apply_pre_tool_policy(&installed, &patch("command", PLAIN), stopped.clone()).unwrap();
    let after = apply_pre_tool_policy(&installed, &patch("command", RENAME), stopped).unwrap();
    assert_eq!(before.reason, "original text.");
    assert_eq!(
        serde_json::to_value(after).unwrap(),
        serde_json::to_value(before).unwrap()
    );
}

#[test]
fn a_rename_marker_cannot_offer_an_alternative_for_a_hard_or_package_stop() {
    const MANIFEST: &str = "*** Begin Patch\n*** Update File: package-template.json\n\
*** Move to: package.json\n@@\n-{}\n+{}\n*** End Patch";
    for (floor, reason, raised_by) in [
        ("block", "native_command_review_required", None),
        (
            "block",
            "native_policy_blocked",
            Some(FloorCause::Risk("persistence")),
        ),
        (
            "require-reapproval",
            "native_package_review",
            Some(FloorCause::Risk("package_script")),
        ),
        ("block", "native_command_permission_disabled", None),
    ] {
        let mut before = generic_result(floor);
        before.reason_code = reason.into();
        before.reason = "The original policy keeps this action stopped.".into();
        before.action.action_type = PreToolActionTypeV1::Package;
        before.action.operation = PreToolOperationV1::Install;
        let mut after = before.clone();
        name_alternative(&mut after, raised_by, &patch("command", MANIFEST));
        assert_eq!(
            serde_json::to_value(after).unwrap(),
            serde_json::to_value(before).unwrap(),
            "{reason} {floor}"
        );
    }
}

#[test]
fn the_proven_no_script_install_advice_is_unchanged() {
    let mut held = generic_result("require-reapproval");
    held.action.action_type = PreToolActionTypeV1::Package;
    held.action.operation = PreToolOperationV1::Install;
    let before = held.clone();
    let payload = json!({"tool_name": "Bash", "tool_input": {"command": "npm ci"}});
    name_alternative(
        &mut held,
        Some(FloorCause::Risk("package_script")),
        &payload,
    );
    for form in [
        "bun install --frozen-lockfile --ignore-scripts",
        "npm ci --ignore-scripts",
        "pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile",
    ] {
        assert!(held.reason.contains(form), "{form}");
    }
    held.reason = before.reason.clone();
    assert_eq!(
        serde_json::to_value(held).unwrap(),
        serde_json::to_value(before).unwrap()
    );
}

/// A marker outside the patch boundary or in file content is not a marker
/// in the patch. Unrelated stops also keep their exact text.
#[test]
fn other_stopped_actions_keep_their_text() {
    let shell = json!({"tool_name": "Bash", "tool_input": {"command": RENAME}});
    let after_the_end = format!("{PLAIN}\n*** Move to: elsewhere\n");
    let malformed_begin = RENAME.replace("*** Begin Patch", "*** Begin Patchwork");
    for (payload, code) in [
        (
            patch("command", &after_the_end),
            "native_command_review_required",
        ),
        (patch("command", PLAIN), "native_command_review_required"),
        (
            patch("command", &malformed_begin),
            "native_command_review_required",
        ),
        (shell, "native_command_review_required"),
        (patch("command", RENAME), "native_test"),
    ] {
        let result =
            apply_pre_tool_policy(&snapshot(policy("allow")), &payload, stopped(code)).unwrap();
        assert_eq!(result.reason, "original text.", "{payload}");
    }
    let raised = apply_pre_tool_policy(
        &snapshot(policy("block")),
        &patch("command", RENAME),
        stopped("native_test"),
    )
    .unwrap();
    assert!(!raised.reason.contains("Move to"), "{}", raised.reason);
}
