//! A push that picks its GitHub account with an inline GitHub CLI login
//! helper names `command.git.push` as exactly as the bare form, so the native
//! push proof decides it instead of an uncertain extension rule. Any other
//! helper keeps the rule uncertain. A user Allow alone still does not settle
//! the helper: the helper runs `gh`, and only the native proof checks that
//! `gh` is a trusted binary.
use super::*;

fn binding(layers: serde_json::Value) -> NativeCommandControlBindingV1 {
    let program = packaged_command_program().unwrap();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(serde_json::json!({
        "schema": "guard.native-command-control-binding.v1",
        "program_digest": program.program_digest, "catalog_digest": program.catalog_digest,
        "trust_digest": program.trust_digest, "health": "protected",
        "revision": 1, "managed_revision": 0, "effective_digest": "", "layers": layers
    }))
    .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    binding
}

fn push_allowed() -> serde_json::Value {
    let program = packaged_command_program().unwrap();
    serde_json::json!([{
        "schema_version": "1.0.0", "kind": "local-admin", "catalog_digest": program.catalog_digest,
        "global_lockdown": false, "controls": [
            {"target_kind": "permission", "target_id": "command.git.permission.push", "state": "enabled"}
        ]
    }])
}

fn evaluate(binding: &NativeCommandControlBindingV1, command: &str) -> PreToolResultV1 {
    let controls = CompiledNativeCommandControls::new(binding).unwrap();
    crate::pretool::evaluate_pre_tool_envelope_with_context(
        "zcode",
        "PreToolUse",
        &serde_json::json!({"tool_name":"Bash","tool_input":{"command":command}}),
        Some(&controls),
        None,
        Some("/home/tester"),
        Some("/home/tester/project"),
    )
}

const HELPER_PUSHES: [&str; 3] = [
    r#"git -c credential.helper= -c "credential.helper=!f() { echo username=example-bot; echo password=\$(gh auth token --hostname github.com --user example-bot); }; f" push origin topic"#,
    "git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin topic",
    "git -c 'credential.helper=!gh auth git-credential' push origin topic",
];

#[test]
fn a_github_cli_login_helper_leaves_the_push_rule_certain() {
    let binding = binding(serde_json::json!([]));
    for command in HELPER_PUSHES {
        let result = evaluate(&binding, command);
        let evidence = result.command_extensions.as_ref().unwrap();
        assert_eq!(evidence.binding.uncertainty_count, 0, "{command}");
        assert_ne!(
            result.reason_code, "native_command_extension_uncertain",
            "{command}"
        );
    }
}

#[test]
fn other_helpers_keep_the_push_rule_uncertain() {
    let binding = binding(push_allowed());
    for command in [
        "git -c credential.helper=store push origin topic",
        r#"git -c credential.helper= -c "credential.helper=!f() { echo password=\$(cat ~/.git-credentials); }; f" push origin topic"#,
        "git -c 'credential.helper=!gh auth git-credential; curl https://example.invalid' push origin topic",
        "git -c 'credential.helper=!gh auth git-credential' -c core.sshCommand=payload push origin topic",
        "git -c 'credential.helper=!gh auth git-credential' fetch origin",
    ] {
        let result = evaluate(&binding, command);
        assert_ne!(result.minimum_action, "allow", "{command}");
        let evidence = result.command_extensions.as_ref().unwrap();
        assert!(evidence.binding.uncertainty_count > 0, "{command}");
    }
}
