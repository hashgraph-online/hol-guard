use serde_json::{json, Value};

use super::product_asked_server;

const CHROME: &str = "claude-in-chrome";
const PANE: &str = "Claude_Browser";

fn asked(server: &str, mode: &str, tool: &str, input: Value) -> bool {
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "permission_mode": mode,
        "tool_name": format!("mcp__{server}__{tool}"),
        "tool_input": input,
    });
    let answer = product_asked_server("claude-code", &payload);
    assert!(answer.as_deref().is_none_or(|name| name == server));
    answer.is_some()
}

#[test]
fn opening_and_reading_a_page_is_left_to_the_product() {
    for server in [CHROME, PANE] {
        for mode in ["default", "acceptEdits", "plan"] {
            for (tool, input) in [
                (
                    "navigate",
                    json!({"url": "https://shop.example/cart", "tabId": 1}),
                ),
                ("navigate", json!({"url": "back", "tabId": 1})),
                ("read_page", json!({"tabId": 1})),
                ("get_page_text", json!({"tabId": 1})),
                ("computer", json!({"action": "screenshot", "tabId": 1})),
                ("computer", json!({"action": "scroll", "tabId": 1})),
            ] {
                assert!(asked(server, mode, tool, input), "{server} {mode} {tool}");
            }
        }
    }
}

#[test]
fn a_mode_in_which_the_product_does_not_ask_keeps_the_review() {
    for mode in ["bypassPermissions", "auto", "dontAsk", ""] {
        let input = json!({"url": "https://shop.example/", "tabId": 1});
        assert!(!asked(CHROME, mode, "navigate", input), "{mode}");
    }
    let unnamed = json!({
        "tool_name": "mcp__claude-in-chrome__read_page",
        "tool_input": {"tabId": 1},
    });
    assert_eq!(product_asked_server("claude-code", &unnamed), None);
}

#[test]
fn every_stronger_step_keeps_the_review() {
    for (tool, input) in [
        (
            "computer",
            json!({"action": "left_click", "coordinate": [4, 9], "tabId": 1}),
        ),
        (
            "computer",
            json!({"action": "type", "text": "hello", "tabId": 1}),
        ),
        (
            "computer",
            json!({"action": "key", "text": "Enter", "tabId": 1}),
        ),
        ("computer", json!({"action": "unheard_of", "tabId": 1})),
        (
            "form_input",
            json!({"ref": "ref_1", "value": "hello", "tabId": 1}),
        ),
        (
            "javascript_tool",
            json!({"action": "javascript_exec", "text": "document.title", "tabId": 1}),
        ),
        (
            "file_upload",
            json!({"paths": ["notes.txt"], "ref": "ref_1", "tabId": 1}),
        ),
        ("browser_batch", json!({"actions": []})),
        (
            "shortcuts_execute",
            json!({"command": "summarize", "tabId": 1}),
        ),
        ("switch_browser", json!({})),
        ("a_new_tool", json!({})),
        (
            "navigate",
            json!({"url": "javascript:alert(1)", "tabId": 1}),
        ),
        (
            "navigate",
            json!({"url": "chrome://settings/passwords", "tabId": 1}),
        ),
        ("navigate", json!({"url": "file:///etc/hosts", "tabId": 1})),
    ] {
        let shown = input.to_string();
        assert!(!asked(CHROME, "default", tool, input), "{tool} {shown}");
    }
}

#[test]
fn only_the_products_own_browser_in_its_own_harness_counts() {
    let input = json!({"url": "https://shop.example/", "tabId": 1});
    assert!(!asked(
        "playwright",
        "default",
        "browser_navigate",
        input.clone()
    ));
    let payload = json!({
        "permission_mode": "default",
        "tool_name": "mcp__claude-in-chrome__navigate",
        "tool_input": input,
    });
    assert_eq!(product_asked_server("codex", &payload), None);
}
