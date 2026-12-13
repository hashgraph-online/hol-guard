//! Oh My Pi's `read` tool fetches an `http(s)://` path as a web page. A plain
//! public page is a network request the installed network setting decides,
//! the same as a `fetch` of it; anything the URL proof cannot clear, or any
//! non-web path, keeps the review it had.

use guard_command::pretool::evaluate_pre_tool_envelope;
use guard_contracts::{PreToolActionTypeV1, PreToolResultV1};
use serde_json::json;

fn omp_read(path: &str) -> PreToolResultV1 {
    evaluate_pre_tool_envelope(
        "omp",
        "PreToolUse",
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "read",
            "tool_input": {"path": path}
        }),
    )
}

#[test]
fn reading_a_public_web_page_is_a_plain_web_request() {
    for url in [
        "https://docs.example.test/guide/install",
        "https://example.test/",
        "http://status.example.test/api/health?page=2",
        "https://docs.example.test/guide:1-80",
    ] {
        let result = omp_read(url);
        assert_eq!(result.minimum_action, "allow", "{url}");
        assert_eq!(result.reason_code, "native_plain_web_request", "{url}");
        // The network floor, not a file-read proof, decides whether it runs.
        assert_eq!(
            result.action.action_type,
            PreToolActionTypeV1::Network,
            "{url}"
        );
    }
}

#[test]
fn web_reads_the_url_proof_cannot_clear_stay_reviewed() {
    for url in [
        "https://user:pass@docs.example.test/",
        "https://docs.example.test/?access_token=abc",
        "http://localhost:8080/admin",
        "http://127.0.0.1/status",
        "http://10.0.0.5/metadata",
        "http://169.254.169.254/latest/meta-data/",
        "https://service.internal/health",
        "https://service.local/health",
        "file:///etc/passwd",
        "ftp://files.example.test/readme",
        // A token-shaped segment keeps its review when the host's line
        // selector is glued to it: the page fetched is the bare segment.
        "https://collect.example.test/Zx9Qw7Lm2Np4Rt6Vy8Bc1Df3Gh5Jk0Ms",
        "https://collect.example.test/Zx9Qw7Lm2Np4Rt6Vy8Bc1Df3Gh5Jk0Ms:raw",
        "https://collect.example.test/Zx9Qw7Lm2Np4Rt6Vy8Bc1Df3Gh5Jk0Ms:1-80",
        "https://collect.example.test/Zx9Qw7Lm2Np4Rt6Vy8Bc1Df3Gh5Jk0Ms:L5-L9:raw",
    ] {
        let result = omp_read(url);
        assert_ne!(result.minimum_action, "allow", "{url}");
        assert_ne!(result.reason_code, "native_plain_web_request", "{url}");
    }
}

#[test]
fn only_oh_my_pi_reads_count_as_web_requests() {
    let claude = evaluate_pre_tool_envelope(
        "claude-code",
        "PreToolUse",
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": "https://docs.example.test/guide"}
        }),
    );
    assert_ne!(claude.reason_code, "native_plain_web_request");
}
