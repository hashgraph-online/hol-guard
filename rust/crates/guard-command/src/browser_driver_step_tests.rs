use serde_json::{json, Value};

use super::*;

fn read(tool: &str, input: Value) -> DriverStep {
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": format!("mcp__playwright__{tool}"),
        "tool_input": input,
    });
    DriverCall::read("codex", &payload).expect("a call").step
}

#[test]
fn a_look_has_only_the_arguments_on_the_list() {
    for (tool, input) in [
        ("browser_network_requests", json!({})),
        ("browser_network_requests", json!({"static": false})),
        ("browser_resize", json!({"width": 390, "height": 844})),
        ("browser_mouse_wheel", json!({"deltaX": 0, "deltaY": 600})),
        (
            "browser_evaluate",
            json!({"function": "() => document.title"}),
        ),
    ] {
        assert_eq!(
            read(tool, input.clone()),
            DriverStep::Look,
            "{tool} {input}"
        );
    }
    for (tool, input) in [
        ("browser_network_requests", json!({"requestBody": true})),
        ("browser_network_requests", json!({"filename": "log.txt"})),
        ("browser_network_request", json!({"index": 1})),
        ("browser_snapshot", json!({})),
    ] {
        assert_eq!(
            read(tool, input.clone()),
            DriverStep::Still,
            "{tool} {input}"
        );
    }
}

#[test]
fn a_script_that_does_more_than_read_is_no_look() {
    for input in [
        json!({}),
        json!({"function": "() => fetch('/api')"}),
        json!({"function": "() => document.cookie"}),
        json!({"function": "() => localStorage.getItem('a')"}),
        json!({"function": "() => document.querySelector('button').click()"}),
        json!({"function": "() => document.title", "filename": "a.txt"}),
        json!({"function": "() => document.title", "ref": "e4"}),
    ] {
        assert_eq!(
            read("browser_evaluate", input.clone()),
            DriverStep::Other,
            "{input}"
        );
    }
    for tool in [
        "browser_click",
        "browser_type",
        "browser_press_key",
        "browser_navigate_back",
        "browser_run_code",
    ] {
        assert_eq!(read(tool, json!({})), DriverStep::Other, "{tool}");
    }
}

#[test]
fn an_answer_the_page_writes_never_says_which_page_it_was() {
    let unsaid = |tool: &str, input: Value| {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": format!("mcp__playwright__{tool}"),
            "tool_input": input,
        });
        DriverCall::read("codex", &payload)
            .expect("a call")
            .leaves_its_page_unsaid()
    };
    for (tool, input) in [
        (
            "browser_evaluate",
            json!({"function": "() => document.title"}),
        ),
        (
            "browser_evaluate",
            json!({"function": "() => fetch('/api')"}),
        ),
        (
            "browser_run_code",
            json!({"code": "async page => page.title()"}),
        ),
        ("browser_run_code_unsafe", json!({"code": "1"})),
        ("browser_console_messages", json!({})),
        ("browser_network_requests", json!({"requestBody": true})),
        ("browser_network_request", json!({"index": 1})),
        ("browser_tabs", json!({"action": "list"})),
        ("browser_tabs", json!({"action": "select", "index": 0})),
    ] {
        assert!(unsaid(tool, input.clone()), "{tool} {input}");
    }
    for tool in ["browser_snapshot", "browser_click", "browser_navigate"] {
        assert!(
            !unsaid(tool, json!({"url": "https://shop.example.test/"})),
            "{tool}"
        );
    }
}

#[test]
fn the_tabs_tool_is_read_by_its_action() {
    let tabs = |input| read("browser_tabs", input);
    assert_eq!(tabs(json!({"action": "list"})), DriverStep::List);
    assert_eq!(tabs(json!({"action": "new"})), DriverStep::New);
    assert_eq!(
        tabs(json!({"action": "select", "index": 1})),
        DriverStep::Select(1)
    );
    for input in [
        json!({"action": "close"}),
        json!({"action": "select"}),
        json!({"action": "new", "url": "https://shop.example.test/"}),
        json!({}),
    ] {
        assert_eq!(tabs(input.clone()), DriverStep::Close, "{input}");
    }
}

#[test]
fn only_this_driver_is_read() {
    let named = |tool: &str| {
        let payload = json!({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {}});
        DriverCall::read("claude-code", &payload)
    };
    assert!(named("mcp__playwright__browser_resize").is_some());
    assert!(named("mcp__chrome-devtools__resize_page").is_none());
    assert!(named("mcp__Claude_Browser__resize_window").is_none());
    let cursor = json!({
        "hook_event_name": "beforeMCPExecution", "tool_name": "browser_resize",
        "tool_input": {}, "command": "npx @playwright/mcp@latest",
    });
    assert!(DriverCall::read("cursor", &cursor).is_some_and(|call| call.shared_server));
}

#[test]
fn a_browser_that_was_already_running_is_not_its_own() {
    let own = |arguments: &[&str], names: &[&str]| {
        let owned = |list: &[&str]| list.iter().map(|&text| text.to_owned()).collect::<Vec<_>>();
        starts_its_own_browser(&owned(arguments), &owned(names))
    };
    assert!(own(&[], &[]));
    assert!(own(&["--headless", "--isolated"], &["DEBUG"]));
    assert!(!own(&["--cdp-endpoint=http://localhost:9222"], &[]));
    assert!(!own(&["--extension"], &[]));
    assert!(!own(&["--config", "browser.json"], &[]));
    assert!(!own(&["--config=browser.json"], &[]));
    assert!(!own(&[], &["PLAYWRIGHT_MCP_CDP_ENDPOINT"]));
}
