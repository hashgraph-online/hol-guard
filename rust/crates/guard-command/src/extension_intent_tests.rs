//! GSB-T104: command extensions label intent in enforced mode; the user's
//! switches still deny; advisory hosts are unchanged.

use super::*;
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::native_command_program::packaged_command_program;
use guard_contracts::NativeCommandControlBindingV1;

/// The GitHub disabled-permission Gauntlet case (`ci/gauntlet/extension_adapters.py`):
/// its extension on, one permission off. The other three cases use installed
/// packs the packaged program does not carry; their projection is covered by
/// `every_user_switch_reason_denies_in_enforced_mode`, which reads the same
/// reason code and observations.
const DISABLED_PERMISSION_CASES: &[(&str, &str, &str)] = &[(
    "command.github",
    "command.github.permission.delete-remote",
    "gh repo delete example-org/example-repo --yes",
)];

/// The other three cases' extensions, for the synthetic results.
const INSTALLED_PACK_CASES: &[(&str, &str)] = &[
    ("command.ollama", "command.ollama.rm"),
    (
        "command.google-workspace.gws",
        "command.google-workspace.gws.send",
    ),
    ("command.salesforce.sf", "command.salesforce.sf.delete"),
];

fn controls(states: &[(&str, &str, &str)]) -> CompiledNativeCommandControls {
    let program = packaged_command_program().unwrap();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(serde_json::json!({
        "schema": "guard.native-command-control-binding.v1",
        "program_digest": program.program_digest, "catalog_digest": program.catalog_digest,
        "trust_digest": program.trust_digest, "health": "protected",
        "revision": 1, "managed_revision": 0, "effective_digest": "", "layers": []
    }))
    .unwrap();
    if !states.is_empty() {
        let controls: Vec<_> = states
            .iter()
            .map(|(kind, id, state)| serde_json::json!({"target_kind": kind, "target_id": id, "state": state}))
            .collect();
        binding.layers = serde_json::from_value(serde_json::json!([{
            "schema_version": "1.0.0", "kind": "local-admin", "catalog_digest": program.catalog_digest,
            "global_lockdown": false, "controls": controls
        }]))
        .unwrap();
    }
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::new(&binding).unwrap()
}

fn evaluate(controls: &CompiledNativeCommandControls, command: &str) -> PreToolResultV1 {
    crate::pretool::evaluate_pre_tool_envelope_with_extensions(
        "omp",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(controls),
        None,
    )
}

const MODES: [EnforcementMode; 3] = [
    EnforcementMode::Advisory,
    EnforcementMode::HarnessContained,
    EnforcementMode::Enforced,
];

#[test]
fn a_permission_the_user_turned_off_stays_off_in_every_mode() {
    for (extension, permission, command) in DISABLED_PERMISSION_CASES {
        let controls = controls(&[
            ("extension", extension, "enabled"),
            ("permission", permission, "disabled"),
        ]);
        let result = evaluate(&controls, command);
        assert_eq!(
            result.minimum_action, "block",
            "{command}: {}",
            result.reason_code
        );
        assert!(
            USER_SWITCH_REASONS.contains(&result.reason_code.as_str()),
            "{command}"
        );
        for mode in MODES {
            let projected = project(mode, &result);
            assert_eq!(projected.decision, "deny", "{command} {mode:?}");
            assert_eq!(projected.minimum_action, "block", "{command} {mode:?}");
            assert_eq!(projected.reason_code, result.reason_code);
            assert!(!projected.relabelled);
            // The extension still names what the command means.
            assert!(
                projected
                    .intent_labels
                    .iter()
                    .any(|label| label.extension_id == *extension),
                "{command}: {:?}",
                projected.intent_labels
            );
        }
    }
}

#[test]
fn a_disabled_extension_still_denies_in_enforced_mode() {
    let controls = controls(&[("extension", "command.github", "disabled")]);
    let result = evaluate(&controls, "gh repo delete example-org/example-repo --yes");
    assert_eq!(result.decision, "deny", "{}", result.reason_code);
    let projected = project(EnforcementMode::Enforced, &result);
    assert_eq!(projected.decision, result.decision);
    assert_eq!(projected.minimum_action, result.minimum_action);
    assert!(!projected.relabelled);
}

#[test]
fn an_extension_review_becomes_an_intent_label_only_in_enforced_mode() {
    let controls = controls(&[]);
    let mut result = evaluate(&controls, "git push --force origin main");
    assert_eq!(result.minimum_action, "review");
    // The reason the extension controls name when only their rule asked.
    result.reason_code = EXTENSION_REVIEW_REASONS[0].to_owned();
    for mode in [EnforcementMode::Advisory, EnforcementMode::HarnessContained] {
        let projected = project(mode, &result);
        assert_eq!(projected.decision, result.decision, "{mode:?}");
        assert_eq!(projected.minimum_action, "review", "{mode:?}");
        assert_eq!(projected.reason_code, result.reason_code, "{mode:?}");
        assert!(!projected.relabelled);
    }
    let enforced = project(EnforcementMode::Enforced, &result);
    assert!(enforced.relabelled);
    assert_eq!(enforced.minimum_action, "allow");
    assert_eq!(enforced.reason_code, INTENT_LABEL_REASON);
    let rules: Vec<&str> = enforced
        .intent_labels
        .iter()
        .map(|label| label.rule_id.as_str())
        .collect();
    assert!(rules.contains(&"command.git.force-push"), "{rules:?}");
}

#[test]
fn an_extension_block_under_the_review_reason_stays_a_block() {
    let controls = controls(&[]);
    let mut result = evaluate(&controls, "git push --force origin main");
    result.decision = "deny".to_owned();
    result.minimum_action = "block".to_owned();
    let projected = project(EnforcementMode::Enforced, &result);
    assert!(!projected.relabelled);
    assert_eq!(projected.minimum_action, "block");
    assert_eq!(projected.decision, "deny");
}

#[test]
fn a_failed_or_uncertain_evaluation_is_never_relabelled() {
    let controls = controls(&[]);
    let mut failed = evaluate(&controls, "git push --force origin main");
    failed.command_extensions.as_mut().unwrap().evaluation_error = Some("synthetic".to_owned());
    assert!(!project(EnforcementMode::Enforced, &failed).relabelled);
    let mut uncertain = evaluate(&controls, "git push --force origin main");
    uncertain.command_extensions.as_mut().unwrap().observations[0]
        .uncertainty_reasons
        .push("parse".to_owned());
    assert!(!project(EnforcementMode::Enforced, &uncertain).relabelled);
    let mut bare = evaluate(&controls, "git push --force origin main");
    bare.command_extensions = None;
    assert!(!project(EnforcementMode::Enforced, &bare).relabelled);
}

#[test]
fn a_result_no_extension_matched_is_the_same_in_every_mode() {
    let controls = controls(&[]);
    let result = evaluate(&controls, "ls");
    for mode in MODES {
        let projected = project(mode, &result);
        assert_eq!(projected.decision, result.decision);
        assert_eq!(projected.reason_code, result.reason_code);
        assert!(projected.intent_labels.is_empty());
    }
}

#[test]
fn every_user_switch_reason_denies_in_enforced_mode() {
    let controls = controls(&[]);
    let template = evaluate(&controls, "gh repo delete example-org/example-repo --yes");
    for (extension, rule) in INSTALLED_PACK_CASES {
        for reason in USER_SWITCH_REASONS {
            let mut result = template.clone();
            result.decision = "deny".to_owned();
            result.policy_action = "block".to_owned();
            result.minimum_action = "block".to_owned();
            result.reason_code = (*reason).to_owned();
            let observation = &mut result.command_extensions.as_mut().unwrap().observations[0];
            observation.extension_id = (*extension).to_owned();
            observation.rule_id = (*rule).to_owned();
            let projected = project(EnforcementMode::Enforced, &result);
            assert_eq!(projected.decision, "deny", "{extension} {reason}");
            assert_eq!(projected.minimum_action, "block", "{extension} {reason}");
            assert_eq!(projected.reason_code, *reason);
            assert!(!projected.relabelled);
            assert_eq!(projected.intent_labels[0].rule_id, *rule);
        }
    }
}

/// The generic review reason may come from a segment no extension matched,
/// as in `git push --force origin main && unknown-tool`, so a label beside it
/// never turns it into an allow.
#[test]
fn a_generic_review_keeps_its_floor_beside_an_extension_label() {
    let controls = controls(&[]);
    let mut result = evaluate(&controls, "git push --force origin main");
    assert!(!result
        .command_extensions
        .as_ref()
        .unwrap()
        .observations
        .is_empty());
    result.reason_code = "native_command_review_required".to_owned();
    let projected = project(EnforcementMode::Enforced, &result);
    assert!(!projected.relabelled);
    assert_eq!(projected.minimum_action, "review");
    assert_eq!(projected.reason_code, "native_command_review_required");
}
