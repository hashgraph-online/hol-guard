//! Synthetic binding tests at the actual fixed-reader selection seam.
use super::{rejudge_with_optional, EVALUATION_FAILED};
use super::super::launch::synthetic_verdict as floor_fixture;
use crate::pretool::generic::optional_workspace_box::{DirectOptionalReview, ProjectionVerdict};
use guard_contracts::{NativeCommandControlBindingV1, PreToolResultV1};
use serde_json::json;

fn complete_review() -> PreToolResultV1 {
    let program = crate::native_command_program::packaged_command_program().unwrap();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(json!({
        "schema":"guard.native-command-control-binding.v1",
        "program_digest":program.program_digest,
        "catalog_digest":program.catalog_digest,
        "trust_digest":program.trust_digest,
        "health":"protected",
        "revision":1,
        "managed_revision":0,
        "effective_digest":"",
        "layers":[],
    })).unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    let controls = crate::native_command_controls::CompiledNativeCommandControls::new(&binding).unwrap();
    let actual = crate::pretool::generic::evaluate_pre_tool_envelope_with_extensions(
        "claude-code", "PreToolUse", &json!({"tool_name":"bash","tool_input":{"command":"echo ready"}}),
        Some(&controls), None,
    );
    let mut review = floor_fixture("review", "native_command_review_required");
    review.action.bounded = true;
    review.command_extensions = actual.command_extensions;
    assert!(review.command_extensions.is_some());
    review
}

#[test]
fn only_a_bound_completed_local_optional_review_recovers_the_fixed_failed_block() {
    let command = r#"LABEL=ready; echo "$LABEL""#;
    let payload = json!({"tool_name":"bash","tool_input":{"command":command}});
    let raw = floor_fixture("block", EVALUATION_FAILED);
    let review = complete_review();
    let mut primary = review.clone();
    crate::pretool::workspace_contained::mark_contained(&mut primary);

    let decide = |raw: PreToolResultV1, mismatch: &str| {
        rejudge_with_optional(raw, &payload, None, |rewritten| {
            let written = crate::pretool::generic::extract_generic_signals(rewritten)
                .unwrap().command.unwrap();
            assert_ne!(written, command);
            let original_binding = if mismatch == "original" { "other" } else { command };
            let projected_binding =
                if mismatch == "projected" { "other" } else { &written };
            let mut chosen = primary.clone();
            if mismatch == "evidence" {
                chosen.command_extensions = None;
            }
            ProjectionVerdict {
                primary: chosen,
                optional_review: Some(DirectOptionalReview::test_review(
                    original_binding,
                    projected_binding,
                    review.clone(),
                    review.clone(),
                )),
            }
        })
    };
    assert_eq!(decide(raw.clone(), ""), review);
    for mismatch in ["original", "projected", "evidence"] {
        assert_eq!(decide(raw.clone(), mismatch), raw);
    }
    let mut sensitive = raw.clone();
    sensitive.action.sensitive_target = true;
    assert_eq!(decide(sensitive.clone(), ""), sensitive);
    let required = floor_fixture("sandbox-required", EVALUATION_FAILED);
    assert_eq!(decide(required.clone(), ""), required);
}
