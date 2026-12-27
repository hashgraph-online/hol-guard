use serde_json::{json, Value};

use super::*;
use crate::browser_hook_mcp::{
    hook_browser_decision, hook_browser_mcp_call, HookBrowserDecision, HookBrowserMcpCall,
};

const PANE: &str = "Claude_Browser";
const CHROME: &str = "claude-in-chrome";

fn call(server: &str, actions: Value) -> HookBrowserMcpCall {
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": format!("mcp__{server}__browser_batch"),
        "tool_input": {"actions": actions},
    });
    hook_browser_mcp_call("claude-code", &payload).expect("a browser call")
}

fn categories(server: &str, actions: Value) -> Vec<String> {
    let call = call(server, actions);
    evaluate_tool_risk(&call.artifact, &call.arguments).unwrap()
}

fn has(categories: &[String], name: &str) -> bool {
    categories.iter().any(|category| category == name)
}

fn step(name: &str, input: Value) -> Value {
    json!({"name": name, "input": input})
}

fn nested(levels: usize, inner: Value) -> Value {
    (1..levels).fold(json!([inner]), |actions, _| {
        json!([step("browser_batch", json!({"actions": actions}))])
    })
}

fn tools(actions: Value) -> Option<Vec<String>> {
    browser_batch_parts(PANE, "browser_batch", &json!({"actions": actions}))
        .map(|parts| parts.into_iter().map(|part| part.tool).collect())
}

#[test]
fn a_batch_is_opened_in_order_with_nested_batches_in_place() {
    let inner = step(
        "browser_batch",
        json!({"actions": [step("find", json!({"query": "price"}))]}),
    );
    let actions = json!([
        step("read_page", json!({})),
        inner,
        {"name": "mcp__Claude_Browser__computer", "input": {"action": "screenshot"}},
        {"name": "get_page_text"},
    ]);
    assert_eq!(
        tools(actions).unwrap(),
        ["read_page", "find", "computer", "get_page_text"]
    );
}

#[test]
fn a_list_guard_cannot_read_in_full_gives_no_parts() {
    let read = || step("read_page", json!({}));
    let too_many: Vec<Value> = (0..=MAX_PARTS).map(|_| read()).collect();
    for actions in [
        json!([]),
        json!("read_page"),
        json!(["read_page"]),
        json!([read(), {"input": {}}]),
        json!([read(), {"name": 4, "input": {}}]),
        json!([read(), {"name": "", "input": {}}]),
        json!([read(), {"name": "find", "input": "price"}]),
        json!([read(), {"name": "find", "input": {}, "then": "upload"}]),
        json!(too_many),
        nested(MAX_DEPTH + 1, read()),
    ] {
        assert_eq!(tools(actions.clone()), None, "{actions}");
        // Guard reads no parts, so the batch is refused unless it lists no step at all.
        let empty = actions == json!([]);
        let call = call(PANE, actions);
        assert_eq!(call.batch_unread(), !empty);
        assert!(matches!(
            hook_browser_decision(&call),
            Some(HookBrowserDecision::Review(_))
        ));
    }
    let full: Vec<Value> = (0..MAX_PARTS).map(|_| read()).collect();
    assert_eq!(tools(json!(full.clone())).unwrap().len(), MAX_PARTS);
    assert!(!call(PANE, json!(full)).batch_unread());
    assert!(!call("notes", json!("read_page")).batch_unread());
    assert_eq!(tools(nested(MAX_DEPTH, read())).unwrap(), ["read_page"]);
}

#[test]
fn a_list_sent_as_text_is_opened_like_the_list_itself() {
    let upload = step("file_upload", json!({"paths": ["notes.txt"]}));
    let actions = json!([step("read_page", json!({})), upload]);
    let text = json!(actions.to_string());
    assert_eq!(tools(text.clone()).unwrap(), ["read_page", "file_upload"]);
    assert!(has(&categories(PANE, text), "browser_transfer"));
    for unreadable in [json!("[{"), json!("{}"), json!("4")] {
        assert_eq!(tools(unreadable.clone()), None, "{unreadable}");
    }
}

#[test]
fn only_the_built_in_browsers_batch_is_opened() {
    let arguments = json!({"actions": [step("read_page", json!({}))]});
    assert!(browser_batch_parts(CHROME, "browser_batch", &arguments).is_some());
    assert_eq!(
        browser_batch_parts("notes", "browser_batch", &arguments),
        None
    );
    assert_eq!(browser_batch_parts(PANE, "read_page", &arguments), None);
}

#[test]
fn a_part_adds_its_own_risks_and_removes_none() {
    for server in [PANE, CHROME] {
        let read = || step("read_page", json!({}));
        let reads = categories(server, json!([read(), read()]));
        assert!(has(&reads, "browser_privileged"), "the batch tool itself");
        assert!(!has(&reads, "browser_transfer"));

        let upload = step("file_upload", json!({"paths": ["notes.txt"]}));
        for actions in [json!([read(), upload.clone()]), nested(MAX_DEPTH, upload)] {
            let hidden = categories(server, actions);
            assert!(has(&hidden, "browser_transfer"), "{server} {hidden:?}");
        }

        let elsewhere = step("navigate", json!({"url": "https://other.example.test/"}));
        let hidden = categories(server, json!([read(), elsewhere]));
        assert!(
            has(&hidden, "browser_external_domain"),
            "{server} {hidden:?}"
        );

        let script = step("javascript_tool", json!({"text": "document.title"}));
        let hidden = categories(server, json!([read(), script]));
        assert!(
            has(&hidden, "browser_sensitive_surface"),
            "{server} {hidden:?}"
        );

        for category in &reads {
            assert!(has(&hidden, category), "{category}");
        }
    }
}

#[test]
fn a_batch_that_opens_guards_own_page_is_refused_like_the_step_alone() {
    let own = step(
        "navigate",
        json!({"url": "http://127.0.0.1:4781/approvals"}),
    );
    let alone = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__Claude_Browser__navigate",
        "tool_input": own["input"],
    });
    let alone = hook_browser_mcp_call("claude-code", &alone).unwrap();
    assert_eq!(
        hook_browser_decision(&alone),
        Some(HookBrowserDecision::GuardOrigin)
    );
    for actions in [json!([own.clone()]), nested(MAX_DEPTH, own)] {
        assert_eq!(
            hook_browser_decision(&call(PANE, actions)),
            Some(HookBrowserDecision::GuardOrigin)
        );
    }
}

fn approval(call: &HookBrowserMcpCall) -> crate::mcp_tool_approval::ToolApprovalHash {
    let request = serde_json::from_value(json!({
        "artifact": call.artifact,
        "artifact_id": "batch",
        "config_path": "settings.json",
        "harness": "claude-code",
        "publisher": null,
        "source_scope": "project",
        "transport": null,
        "arguments": call.arguments,
        "config": null,
        "workspace": null,
    }))
    .unwrap();
    crate::mcp_tool_approval::build_tool_approval_digest(&request).unwrap()
}

#[test]
fn an_approval_saved_for_a_batch_keeps_its_own_material() {
    let batch = call(
        PANE,
        json!([step("file_upload", json!({"paths": ["notes.txt"]}))]),
    );
    let unnamed =
        crate::mcp_tool_risk::evaluate_step_risk(&batch.artifact, &batch.arguments, None).unwrap();
    assert_eq!(approval(&batch).risk_categories, unnamed);
}

#[test]
fn a_tool_the_profile_named_later_keeps_the_approvals_saved_before() {
    let saved = |server: &str, tool: &str| {
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": format!("mcp__{server}__{tool}"),
            "tool_input": {"tabId": "1", "actions": []},
        });
        let call = hook_browser_mcp_call("claude-code", &payload).unwrap();
        let saved = approval(&call);
        let named = |risk: &String| risk == "browser_privileged";
        (
            saved.browser_intent_was_applied,
            saved.risk_categories.iter().any(named),
        )
    };
    for tool in [
        "browser_batch",
        "preview_list",
        "preview_start",
        "preview_stop",
        "preview_logs",
        "tabs_context",
        "tabs_select",
    ] {
        assert_eq!(saved("Claude_Browser", tool), (false, false), "{tool}");
    }
    assert!(saved("Claude_Browser", "navigate").0);
    assert_eq!(saved("claude-in-chrome", "browser_batch"), (true, true));
}
