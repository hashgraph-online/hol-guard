//! What each agent reads when Guard holds a browser step without asking anyone.

use guard_contracts::SilentReviewBlockInputsV1;
use serde_json::json;

use super::respond;

const HELD: &str = "Guard did not run this step. It runs a script on the page. \
     Read the page with the browser's own reading tool instead.";

fn text_for(harness: &str, reason: &str) -> String {
    let result = json!({
        "decision": "review",
        "minimum_action": "review",
        "policy_action": "review",
        "reason": reason,
        "reason_code": "native_mcp_tool_review",
    });
    let inputs = SilentReviewBlockInputsV1 {
        harness: harness.to_owned(),
        result: result.as_object().cloned().expect("result object"),
        setup_reason: None,
        queued: true,
        request_id: Some("abc".to_owned()),
        approval_url: Some("http://127.0.0.1:4781/requests/abc".to_owned()),
        // The person chose to be asked. A hold still interrupts nobody.
        ask: true,
        retry_reuses_approval: true,
        exact_action_allowable: true,
        connector_is_local: false,
        guard_home: "/home/dev/.hol-guard".to_owned(),
        home_dir: "/home/dev".to_owned(),
    };
    let block = respond(&inputs, |_, reason, url| Some(format!("{reason} {url}"))).expect("block");
    json!(block.response).to_string()
}

#[test]
fn the_reason_and_the_safe_way_reach_every_agent_without_a_link() {
    for harness in ["claude-code", "codex", "cursor"] {
        let text = text_for(harness, HELD);
        assert!(text.contains(HELD), "{harness}: {text}");
        assert!(text.contains("\"prompted\":false"), "{harness}: {text}");
        for hint in ["http", "/requests/", "approvals", "approve", "inbox"] {
            assert!(!text.contains(hint), "{harness} shows {hint}: {text}");
        }
    }
}

#[test]
fn a_review_that_asks_is_not_told_as_a_hold() {
    for harness in ["claude-code", "codex", "cursor"] {
        let text = text_for(harness, "It runs a script on the page.");
        assert!(
            !text.contains("Guard did not run this step."),
            "{harness}: {text}"
        );
        assert!(text.contains("approv"), "{harness}: {text}");
    }
}
