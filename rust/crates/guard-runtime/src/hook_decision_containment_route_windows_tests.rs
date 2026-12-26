//! The Windows route of a project command into its workspace sandbox.
//!
//! The sandbox shipped for Windows while the route table still left it out, so
//! a project command was refused where macOS and Linux ran it.

use guard_contracts::ContainmentSinkInputsV1;

use super::containment_sink;

fn inputs(harness: &str) -> ContainmentSinkInputsV1 {
    ContainmentSinkInputsV1 {
        harness: harness.to_owned(),
        platform: "windows".to_owned(),
        bridge: harness == "codex",
        receipt_only: false,
        event_name: Some("PreToolUse".to_owned()),
        tool_name: Some("Bash".to_owned()),
        command_is_text: true,
        decision: Some("deny".to_owned()),
        policy_action: Some("sandbox-required".to_owned()),
        reason_code: Some("native_workspace_containment_required".to_owned()),
        required_execution_profile: Some("workspace-contained-v1".to_owned()),
        observe_mode: false,
    }
}

fn answer(inputs: &ContainmentSinkInputsV1) -> (Option<String>, Option<String>) {
    let sink = containment_sink(inputs).expect("a well-formed query");
    (sink.profile, sink.kept_because)
}

#[test]
fn a_project_command_reaches_its_workspace_sandbox() {
    for harness in ["claude-code", "codex"] {
        assert_eq!(
            answer(&inputs(harness)).0.as_deref(),
            Some("workspace-contained-v1"),
            "{harness}"
        );
    }
}

#[test]
fn a_harness_with_no_windows_sink_keeps_its_answer() {
    for harness in ["zcode", "grok", "qoder"] {
        assert_eq!(
            answer(&inputs(harness)).1.as_deref(),
            Some("platform_has_no_sink"),
            "{harness}"
        );
    }
}

#[test]
fn a_recheck_never_starts_a_run() {
    let mut recheck = inputs("claude-code");
    recheck.receipt_only = true;
    assert_eq!(answer(&recheck).1.as_deref(), Some("receipt_only"));
}

#[test]
fn a_profile_with_no_windows_sink_is_kept_and_says_why() {
    let mut git = inputs("claude-code");
    git.reason_code = Some("native_git_readonly_containment_required".to_owned());
    git.required_execution_profile = Some("git-readonly-v1".to_owned());
    assert_eq!(answer(&git).1.as_deref(), Some("platform_has_no_sink"));
}
