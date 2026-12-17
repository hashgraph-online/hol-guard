use super::*;
use guard_contracts::{BuiltInToolKind, HarnessDelivery, SandboxToggleMechanism};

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
