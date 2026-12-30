use super::no_rule_lost;
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::native_command_program::packaged_command_program;
use guard_contracts::{NativeCommandControlBindingV1, PreToolResultV1};
use serde_json::json;

fn controls() -> CompiledNativeCommandControls {
    let program = packaged_command_program().unwrap();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(json!({
        "schema": "guard.native-command-control-binding.v1",
        "program_digest": program.program_digest, "catalog_digest": program.catalog_digest,
        "trust_digest": program.trust_digest, "health": "protected",
        "revision": 1, "managed_revision": 0, "effective_digest": "", "layers": []
    }))
    .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::new(&binding).unwrap()
}

fn judge(command: &str) -> PreToolResultV1 {
    crate::pretool::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        Some("/home/tester"),
        Some("/home/tester/project"),
    )
}

#[test]
fn a_rule_only_the_issued_command_matched_is_lost() {
    let (watched, plain) = (judge("git push --force origin main"), judge("ls"));
    let rules = watched.command_extensions.as_ref().unwrap();
    assert!(!rules.observations.is_empty());
    assert!(!no_rule_lost(&watched, &plain));
    assert!(no_rule_lost(&watched, &watched));
    assert!(no_rule_lost(&plain, &watched));
}

#[test]
fn a_check_that_did_not_finish_answers_nothing() {
    let plain = judge("ls");
    let failed = |kind: &str| {
        let mut result = plain.clone();
        let rules = result.command_extensions.as_mut().unwrap();
        rules.evaluation_error = Some("native_command_evaluation_failed".into());
        rules.evaluation_error_kind = Some(kind.into());
        result
    };
    let late = failed("deadline_expired_reviewable");
    assert!(!no_rule_lost(&late, &late));
    assert!(!no_rule_lost(&late, &plain));
    assert!(!no_rule_lost(&plain, &late));
    let unread = failed("unmodeled_construct");
    // A text nobody could read names no rule; the full one was read whole.
    assert!(no_rule_lost(&unread, &plain));
    assert!(!no_rule_lost(&plain, &unread));
    assert!(!no_rule_lost(
        &failed("delegated_evaluation_failed"),
        &plain
    ));
    let mut bare = plain.clone();
    bare.command_extensions = None;
    assert!(!no_rule_lost(&bare, &plain));
    assert!(!no_rule_lost(&plain, &bare));
}
