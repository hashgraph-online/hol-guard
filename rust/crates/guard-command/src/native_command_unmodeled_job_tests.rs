use crate::native_command_controls::CompiledNativeCommandControls;
use crate::native_command_program::packaged_command_program;
use guard_contracts::{NativeCommandControlBindingV1, PreToolResultV1};

fn evaluate(command: &str) -> PreToolResultV1 {
    let program = packaged_command_program().unwrap();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(serde_json::json!({
        "schema": "guard.native-command-control-binding.v1",
        "program_digest": program.program_digest, "catalog_digest": program.catalog_digest,
        "trust_digest": program.trust_digest, "health": "protected",
        "revision": 1, "managed_revision": 0, "effective_digest": "", "layers": []
    }))
    .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    let controls = CompiledNativeCommandControls::new(&binding).unwrap();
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

fn answer(command: &str) -> (String, String) {
    let result = evaluate(command);
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_background_job_keeps_the_foreground_refusal() {
    for command in [
        "CURL_CA_BUNDLE=/tmp/anchor.pem; ls .",
        "PGSSLMODE=disable; ls .",
        "SSL_CERT_FILE=/tmp/anchor.pem; curl -s https://example.com/",
        "env -u PATH npm run build",
        "./nice cargo build",
        "./nice -n 10 npm run build",
        "./nohup npm test",
        "nohup -f npm run build",
    ] {
        let plain = answer(command);
        assert_eq!(plain.0, "block", "{command}");
        for form in [
            format!("{command} &"),
            format!("{command} & wait"),
            format!("{command} & true"),
            format!("{command} & disown"),
            format!("({command}) &"),
            format!("{{ {command}; }} &"),
            format!("{command} & ls . & wait"),
            format!("ls . & {command} & wait"),
        ] {
            assert_eq!(answer(&form), plain, "{form}");
        }
    }
}

#[test]
fn a_quiet_background_job_is_not_refused() {
    for command in [
        "npm run dev & sleep 1; curl -s http://localhost:5173/; wait",
        "cargo test & wait",
        "nohup npm test &",
        "ls . & wait",
        "ls . 2>&1",
        "ls . &>out.log",
        "echo 'a & b'",
        "curl -s \"http://localhost:5173/?a=1&b=2\"",
        "ls . & pid=$!; trap 'kill \"$pid\"' EXIT; ls .",
    ] {
        assert_ne!(answer(command).0, "block", "{command}");
    }
}
