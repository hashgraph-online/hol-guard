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
fn navigating_to_a_named_page_is_a_candidate_for_product_prompt_deduplication() {
    for server in [CHROME, PANE] {
        for mode in ["default", "acceptEdits", "plan"] {
            assert!(asked(
                server,
                mode,
                "navigate",
                json!({"url": "https://shop.example/cart", "tabId": 1}),
            ));
        }
    }
}

#[test]
fn the_product_prompt_cannot_prove_which_page_a_targetless_call_reads() {
    for server in [CHROME, PANE] {
        for mode in ["default", "acceptEdits", "plan"] {
            for (tool, input) in [
                ("navigate", json!({"url": "back", "tabId": 1})),
                ("navigate", json!({"url": "forward", "tabId": 1})),
                ("navigate", json!({"tabId": 1})),
                ("read_page", json!({})),
                ("read_page", json!({"tabId": 1})),
                ("get_page_text", json!({"tabId": 1})),
                ("computer", json!({"action": "screenshot", "tabId": 1})),
                ("computer", json!({"action": "zoom", "tabId": 1})),
                ("computer", json!({"action": "scroll", "tabId": 1})),
                (
                    "read_page",
                    json!({"tabId": 1, "url": "https://shop.example/",
                           "browser_current_page_url": "https://shop.example/"}),
                ),
            ] {
                assert!(!asked(server, mode, tool, input), "{server} {mode} {tool}");
            }
        }
    }
}

#[test]
fn a_named_guard_destination_is_never_left_to_the_product() {
    use crate::browser_guard_origin::tests::{guard_home, with_guard_home};
    let home = guard_home("product-prompt", Some(51234));
    with_guard_home(&home.0, || {
        for server in [CHROME, PANE] {
            for target in ["http://localhost:51234/", "http://127.1:51234/"] {
                assert!(!asked(
                    server,
                    "default",
                    "navigate",
                    json!({"url": target, "tabId": 1}),
                ));
            }
        }
    });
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

#[test]
fn scalar_script_and_download_fields_supply_redacted_review_metadata() {
    use crate::browser_action_project::{
        project_browser_action, BrowserProjection, BrowserProjectionContext,
    };
    use crate::browser_driver_match::{match_browser_driver, BrowserToolCallIdentity};
    use crate::browser_first_party_drivers::first_party_browser_drivers;
    use guard_contracts::{BrowserInputKindV1, BrowserVerbV1};

    for (server, tool, arguments, verb, kind, length) in [
        (
            CHROME,
            "browser_repl",
            json!({"code": "document.title"}),
            BrowserVerbV1::Evaluate,
            BrowserInputKindV1::Script,
            14,
        ),
        (
            "claude_browser",
            "browser_repl",
            json!({"code": "document.title"}),
            BrowserVerbV1::Evaluate,
            BrowserInputKindV1::Script,
            14,
        ),
        (
            "claude_browser",
            "save_download",
            json!({"path": "report.pdf"}),
            BrowserVerbV1::Download,
            BrowserInputKindV1::File,
            10,
        ),
    ] {
        let matched = match_browser_driver(
            first_party_browser_drivers(),
            &BrowserToolCallIdentity {
                harness_tool_name: "",
                mcp_server_name: Some(server),
                mcp_tool_name: Some(tool),
                package: None,
            },
        )
        .expect("first-party operation");
        let BrowserProjection::Classified(action) = project_browser_action(
            &matched,
            arguments.as_object().unwrap(),
            &BrowserProjectionContext::default(),
        ) else {
            panic!("unclassified operation: {server}:{tool}");
        };
        assert_eq!(action.verb, verb);
        let input = action.input.expect("redacted input metadata");
        assert_eq!(input.kind, kind);
        assert_eq!(input.length, length);
        assert!(input.digest.is_some());
        assert!(!asked(server, "default", tool, arguments));
    }
}
