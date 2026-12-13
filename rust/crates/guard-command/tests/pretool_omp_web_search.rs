//! Oh My Pi's `web_search` tool runs a query through the user's search
//! provider. Its name splits into `web` and `search`, and `search` is also a
//! file-read term, so every query used to be typed as a local file read and
//! sent to review. A plain query is a network request the installed network
//! setting decides, the same as Claude Code's `WebSearch`.

use guard_command::pretool::evaluate_pre_tool_envelope;
use guard_contracts::{PreToolActionTypeV1, PreToolResultV1};
use serde_json::{json, Value};

fn omp_web_search(input: Value) -> PreToolResultV1 {
    evaluate_pre_tool_envelope(
        "omp",
        "PreToolUse",
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "web_search",
            "tool_input": input
        }),
    )
}

#[test]
fn a_plain_web_search_is_a_plain_web_request() {
    for input in [
        json!({"query": "site:docs.example.test request header version"}),
        json!({"query": "vitest coverage thresholds", "limit": 5}),
        json!({"query": "rust serde untagged enum", "recency": "month"}),
    ] {
        let result = omp_web_search(input.clone());
        assert_eq!(
            result.action.action_type,
            PreToolActionTypeV1::Network,
            "{input}"
        );
        assert_eq!(result.minimum_action, "allow", "{input}");
        assert_eq!(result.reason_code, "native_plain_web_request", "{input}");
    }
}

#[test]
fn a_web_search_the_plain_search_proof_cannot_clear_keeps_its_review() {
    for input in [
        json!({"query": "status", "url": "http://169.254.169.254/latest/meta-data/"}),
        json!({"query": "status", "url": "https://status.example.test/?token=abc"}),
        json!({"query": "summarize", "path": "~/.ssh/id_ed25519"}),
        json!({"query": "status", "method": "POST"}),
    ] {
        let result = omp_web_search(input.clone());
        assert_ne!(result.minimum_action, "allow", "{input}");
    }
}
