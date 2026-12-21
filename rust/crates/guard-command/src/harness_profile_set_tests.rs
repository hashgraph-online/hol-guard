use super::*;
use guard_contracts::{
    BuiltInToolKind, HarnessDelivery, HookFailureBehavior, SandboxCoexistence,
    SandboxToggleMechanism,
};

#[test]
fn every_built_in_profile_parses_passes_its_bounds_and_names_its_harness() {
    for (harness, text) in SOURCES {
        let profile = parse(text, harness).unwrap_or_else(|| panic!("{harness} profile"));
        assert_eq!(profile.id, format!("harness.{harness}"));
        assert!(!profile.publisher.verified, "{harness}");
        assert!(profile.has_direct_delivery(), "{harness}");
        assert!(
            !profile.delivery.contains(&HarnessDelivery::ReceiptReissue),
            "{harness}"
        );
    }
    assert_eq!(
        harnesses(),
        vec![
            "claude-code",
            "codex",
            "cursor",
            "devin",
            "grok",
            "omp",
            "opencode",
            "qoder",
            "zcode"
        ]
    );
}

#[test]
fn a_harness_with_its_own_sandbox_names_the_switch_that_turns_it_off() {
    for harness in harnesses() {
        let profile = profile(harness).expect("built-in profile");
        if profile.own_sandbox.present {
            assert!(
                profile.own_sandbox.disable_when_guard_boxed.is_some(),
                "{harness}"
            );
        }
    }
    let codex = profile("codex").expect("codex");
    let toggle = codex
        .own_sandbox
        .disable_when_guard_boxed
        .as_ref()
        .expect("toggle");
    assert_eq!(toggle.mechanism, SandboxToggleMechanism::ConfigKey);
    assert_eq!(toggle.name, "sandbox_mode");
    let cursor = profile("cursor").expect("cursor");
    let toggle = cursor
        .own_sandbox
        .disable_when_guard_boxed
        .as_ref()
        .expect("toggle");
    assert_eq!(toggle.mechanism, SandboxToggleMechanism::LaunchFlag);
    assert!(!profile("omp").expect("omp").own_sandbox.present);
}

#[test]
fn only_claude_code_declares_host_ui_tools() {
    for harness in harnesses() {
        let declared = !profile(harness).expect("profile").host_ui_tools.is_empty();
        assert_eq!(declared, harness == "claude-code", "{harness}");
    }
}

#[test]
fn every_shell_tool_names_its_command_field() {
    for harness in harnesses() {
        let tools = &profile(harness).expect("profile").built_in_tools;
        let shells: Vec<_> = tools
            .iter()
            .filter(|tool| tool.kind == BuiltInToolKind::Shell)
            .collect();
        assert_eq!(shells.len(), 1, "{harness}");
        assert_eq!(
            shells[0].fields.command.as_deref(),
            Some(&["command".to_owned()][..]),
            "{harness}"
        );
    }
}

#[test]
fn an_unknown_or_aliased_harness_has_no_profile() {
    for harness in ["", "pi", "gemini", "Claude-Code", "harness.codex"] {
        assert!(profile(harness).is_none(), "{harness}");
    }
}

#[test]
fn a_profile_naming_another_harness_or_out_of_bounds_is_left_out() {
    let text = SOURCES[1].1;
    assert!(parse(text, "cursor").is_none());
    let mut value: serde_json::Value = serde_json::from_str(text).expect("profile");
    value["delivery"] = serde_json::json!([]);
    assert!(parse(&value.to_string(), "codex").is_none());
    let mut value: serde_json::Value = serde_json::from_str(text).expect("profile");
    value["providerHosts"] = serde_json::json!(["Not A Host"]);
    assert!(parse(&value.to_string(), "codex").is_none());
}

#[test]
fn every_built_in_profile_records_its_hook_failure_modes() {
    for harness in harnesses() {
        let profile = profile(harness).expect("built-in profile");
        assert!(profile.hook_failure.is_some(), "{harness}");
    }
    for harness in ["claude-code", "codex"] {
        let record = profile(harness).expect("profile").hook_failure_or_unknown();
        assert_eq!(record.timeout, HookFailureBehavior::FailOpen, "{harness}");
        assert_eq!(record.crash, HookFailureBehavior::FailOpen, "{harness}");
    }
    let cursor = profile("cursor").expect("cursor");
    let toggle = cursor
        .own_sandbox
        .disable_when_guard_boxed
        .as_ref()
        .expect("toggle");
    assert_eq!(toggle.mechanism, SandboxToggleMechanism::LaunchFlag);
    assert!(!profile("omp").expect("omp").own_sandbox.present);
}

#[test]
fn only_claude_code_declares_host_ui_tools() {
    for harness in harnesses() {
        let declared = !profile(harness).expect("profile").host_ui_tools.is_empty();
        assert_eq!(declared, harness == "claude-code", "{harness}");
    }
}

#[test]
fn every_shell_tool_names_its_command_field() {
    for harness in harnesses() {
        let tools = &profile(harness).expect("profile").built_in_tools;
        let shells: Vec<_> = tools
            .iter()
            .filter(|tool| tool.kind == BuiltInToolKind::Shell)
            .collect();
        assert_eq!(shells.len(), 1, "{harness}");
        assert_eq!(
            shells[0].fields.command.as_deref(),
            Some(&["command".to_owned()][..]),
            "{harness}"
        );
    }
}

#[test]
fn an_unknown_or_aliased_harness_has_no_profile() {
    for harness in ["", "pi", "gemini", "Claude-Code", "harness.codex"] {
        assert!(profile(harness).is_none(), "{harness}");
    }
}

#[test]
fn a_profile_naming_another_harness_or_out_of_bounds_is_left_out() {
    let text = SOURCES[1].1;
    assert!(parse(text, "cursor").is_none());
    let mut value: serde_json::Value = serde_json::from_str(text).expect("profile");
    value["delivery"] = serde_json::json!([]);
    assert!(parse(&value.to_string(), "codex").is_none());
    let mut value: serde_json::Value = serde_json::from_str(text).expect("profile");
    value["providerHosts"] = serde_json::json!(["Not A Host"]);
    assert!(parse(&value.to_string(), "codex").is_none());
}

#[test]
fn every_built_in_profile_records_its_hook_failure_modes() {
    for harness in harnesses() {
        let profile = profile(harness).expect("built-in profile");
        assert!(profile.hook_failure.is_some(), "{harness}");
    }
    for harness in ["claude-code", "codex"] {
        let record = profile(harness).expect("profile").hook_failure_or_unknown();
        assert_eq!(record.timeout, HookFailureBehavior::FailOpen, "{harness}");
        assert_eq!(record.crash, HookFailureBehavior::FailOpen, "{harness}");
    }
    let cursor = profile("cursor").expect("cursor").hook_failure_or_unknown();
    assert_eq!(cursor.timeout, HookFailureBehavior::Unknown);
}

#[test]
fn a_profile_without_a_hook_failure_record_reads_unknown_in_every_mode() {
    let text = include_str!("harness_profiles/omp.v1.json");
    let mut value: serde_json::Value = serde_json::from_str(text).expect("json");
    value.as_object_mut().expect("object").remove("hookFailure");
    let parsed = parse(&value.to_string(), "omp").expect("parses without the record");
    assert!(parsed.hook_failure.is_none());
    assert_eq!(
        parsed.hook_failure_or_unknown(),
        guard_contracts::HookFailureV1::UNKNOWN
    );
    value["hookFailure"] = serde_json::json!({"timeout": "sometimes"});
    assert!(parse(&value.to_string(), "omp").is_none());
}

#[test]
fn sandbox_coexistence_is_recorded_for_each_harness_that_has_or_may_have_a_sandbox() {
    for harness in harnesses() {
        let profile = profile(harness).expect("profile");
        let recorded = profile.own_sandbox.coexistence_or_unchecked();
        assert!(profile.own_sandbox.coexistence.is_some(), "{harness}");
        if profile.own_sandbox.disable_when_guard_boxed.is_some() {
            assert!(
                matches!(
                    recorded,
                    SandboxCoexistence::SwitchLiveChecked | SandboxCoexistence::SwitchDocumented
                ),
                "{harness}"
            );
        }
    }
    let claude = profile("claude-code").expect("claude-code");
    assert_eq!(
        claude.own_sandbox.coexistence_or_unchecked(),
        SandboxCoexistence::SwitchLiveChecked
    );
    // Devin's `--sandbox` preview is open under GSB-T050.
    let devin = profile("devin").expect("devin");
    assert_eq!(
        devin.own_sandbox.coexistence_or_unchecked(),
        SandboxCoexistence::Unchecked
    );
}
