//! A withheld output names the lines that hold the credential.
//!
//! Reading a test file full of sample URLs (`url.password = ...`,
//! `scheme://user:pass@host`) withheld the whole output with a reason that
//! named nothing, so an agent ran the same read in other shapes and was
//! stopped each time. The output is still withheld; the reason now names the
//! output lines to leave out.

use guard_contracts::NativeHookRequestV1;
use guard_hook_core::review_post_tool;
use serde_json::json;

fn request(stdout: String) -> NativeHookRequestV1 {
    NativeHookRequestV1 {
        protocol_version: 1,
        request_id: Some("secret-output-lines".into()),
        harness: "codex".into(),
        event_name: "PostToolUse".into(),
        payload: json!({
            "tool_name": "Bash",
            "tool_input": {"command": "sed -n '100,112p' tests/test_urls.py"},
            "tool_response": stdout,
        }),
        cwd: None,
        home_dir: "/tmp".into(),
        guard_home: "/tmp/guard".into(),
        source_ref_external_allowed: false,
        observe_mode: false,
        deadline_budget_ms: Some(9_000),
    }
}

#[test]
fn a_withheld_output_names_the_lines_holding_the_credential() {
    // Synthetic URL passwords, split so this file holds no match itself.
    let first = [
        "https://deploy:",
        "Zq8vN2mLx4Rt7wPk",
        "@build.internal/repo",
    ]
    .concat();
    let second = ["https://ci:", "Hy3kP9sQw2Lm6zXc", "@mirror.internal/repo"].concat();
    let stdout = format!(
        "def test_parse():\n    url = URL('{first}')\n    assert url.host\n\n\ndef test_mirror():\n    url = URL('{second}')\n"
    );
    let response = review_post_tool(&request(stdout));
    assert_eq!(response.decision, "deny");
    assert_eq!(response.reason_code, "output_secret_match");
    let reason = response.reason.unwrap_or_default();
    assert!(
        reason.contains("Lines 2, 7 of the output look like a credential"),
        "{reason}"
    );
    assert!(
        !reason.contains("Zq8v") && !reason.contains("Hy3k"),
        "{reason}"
    );
}
