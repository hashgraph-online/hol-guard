//! Typed result-floor regressions; no actual shell commands are run.
use super::super::launch::synthetic_verdict as floor_fixture;
use super::{rejudge, written_out, EVALUATION_FAILED};
use serde_json::json;

#[test]
fn a_projected_containment_requirement_is_not_an_ordinary_approval() {
    let payload =
        json!({"tool_name":"bash","tool_input":{"command":r#"LABEL=ready; echo "$LABEL""#}});
    let raw = floor_fixture("block", EVALUATION_FAILED);
    for reason in [
        crate::pretool::workspace_contained::REASON,
        "native_python_eval_readonly_containment_required",
    ] {
        let projected = floor_fixture("sandbox-required", reason);
        let calls = std::cell::Cell::new(0);
        let result = rejudge(raw.clone(), &payload, None, |written| {
            assert_ne!(written, &payload);
            calls.set(calls.get() + 1);
            projected.clone()
        });
        assert!(calls.get() > 0);
        assert_eq!(result, raw, "{reason}");
    }
}

#[test]
fn a_hard_refusal_or_original_containment_is_not_rejudged() {
    let payload =
        json!({"tool_name":"bash","tool_input":{"command":r#"LABEL=ready; echo "$LABEL""#}});
    for raw in [
        floor_fixture("block", "native_command_permission_disabled"),
        floor_fixture(
            "sandbox-required",
            crate::pretool::workspace_contained::REASON,
        ),
    ] {
        let result = rejudge(raw.clone(), &payload, None, |_| {
            panic!("original hard floor must not be rejudged")
        });
        assert_eq!(result, raw);
    }
    // A reason string is not authority to relax actual containment. If the
    // older failed-reason branch is reached, only a named hard block counts.
    let raw = floor_fixture("sandbox-required", EVALUATION_FAILED);
    let result = rejudge(raw.clone(), &payload, None, |_| {
        floor_fixture("allow", "native_command_allowed")
    });
    assert_eq!(result, raw);
    let blocked = floor_fixture("block", "native_command_permission_disabled");
    let result = rejudge(raw, &payload, None, |_| blocked.clone());
    assert_eq!(result, blocked);
}

#[test]
fn a_fixed_spelling_without_launch_proof_keeps_the_original_refusal() {
    let payload =
        json!({"tool_name":"bash","tool_input":{"command":r#"LABEL=ready; echo "$LABEL""#}});
    let raw = floor_fixture("block", EVALUATION_FAILED);
    // Preserve the original branch's exact projected block, review and
    // reapproval coverage through the current real rejudge seam.
    for action in ["block", "review", "require-reapproval"] {
        let projected = floor_fixture(action, "native_synthetic_projection");
        let result = rejudge(raw.clone(), &payload, None, |_| projected.clone());
        assert_eq!(result, projected);
    }
    for action in ["allow", "warn"] {
        let projected = floor_fixture(action, "native_synthetic_projection");
        let result = rejudge(raw.clone(), &payload, None, |_| projected.clone());
        assert_eq!(result.minimum_action, "review");
        assert_eq!(result.decision, "deny");
        assert!(!result.explicitly_benign);
    }
}

#[test]
fn a_workspace_shaped_projection_cannot_authorize_new_containment() {
    // The original command is never executed. Ensure the fixed reader
    // reaches a distinct projected command and receives a mandatory result.
    let raw = floor_fixture("block", EVALUATION_FAILED);
    let required = floor_fixture(
        "sandbox-required",
        crate::pretool::workspace_contained::REASON,
    );
    let command = "F=package.json && cat $F && wc -l \"$F\"";
    let payload = json!({"tool_name":"bash","tool_input":{"command":command}});
    assert!(written_out(command).is_some());
    let calls = std::cell::Cell::new(0);
    let result = rejudge(raw.clone(), &payload, None, |written| {
        assert_ne!(written, &payload);
        calls.set(calls.get() + 1);
        required.clone()
    });
    assert!(calls.get() > 0);
    assert_eq!(result, raw);
}
