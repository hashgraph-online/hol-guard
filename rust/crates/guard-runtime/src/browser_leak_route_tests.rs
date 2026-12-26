use super::super::tests::{allowed, call, envelope, held};
use super::super::{hook, STEERING};
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};

const SCRIPT: &str = "mcp__claude-in-chrome__javascript_tool";

fn review(action: &str, code: &str) -> PreToolResultV1 {
    PreToolResultV1 {
        decision: "deny".into(),
        policy_action: action.into(),
        minimum_action: action.into(),
        reason_code: code.into(),
        reason: "ordinary review".into(),
        explicitly_benign: false,
        ..allowed()
    }
}

fn answer(payload: &Value, before: PreToolResultV1) -> PreToolResultV1 {
    hook::apply_to_envelope(
        &envelope(payload.clone()),
        "claude-code",
        "PreToolUse",
        before,
    )
}

fn asked(session: &str, id: &str, tool: &str, input: Value) -> PreToolResultV1 {
    answer(
        &call(session, id, tool, input),
        review("review", "native_mcp_tool_review"),
    )
}

fn script(text: &str) -> Value {
    json!({"action": "javascript_exec", "tabId": 1, "text": text})
}

/// The agent's page is `address` from now on.
fn opened(session: &str, address: &str) {
    let id = format!("open {address}");
    let input = json!({"tabId": 1, "url": address});
    let payload = call(session, &id, "mcp__claude-in-chrome__navigate", input);
    hook::note_verdict(&envelope(payload), "claude-code", "PreToolUse", &allowed());
}

#[test]
fn a_script_that_asks_is_held_once_and_then_asks() {
    let session = "route-once";
    opened(session, "https://docs.example/");
    let first = asked(session, "1", SCRIPT, script("document.title"));
    assert!(held(&first), "{}", first.reason);
    assert_eq!(first.reason_code, "native_mcp_tool_review");
    assert_eq!(first.minimum_action, "review");
    assert_eq!(
        first.reason,
        "Guard did not run this step. It runs a script on the page. \
         Read the page with the browser's own reading tool instead."
    );
    // The same call judged again has the same answer. Other words are still a second try.
    assert!(held(&asked(session, "1", SCRIPT, script("document.title"))));
    let second = asked(session, "2", SCRIPT, script("document.body.innerText"));
    assert_eq!(second.reason, "ordinary review");
}

#[test]
fn the_third_held_site_is_one_card() {
    let session = "route-steering";
    for (at, site) in ["one", "two", "three", "four"].iter().enumerate() {
        opened(session, &format!("https://{site}.example/"));
        let answer = asked(session, &at.to_string(), SCRIPT, script("document.title"));
        assert_eq!(held(&answer), at != 2, "{site}: {}", answer.reason);
        assert_eq!(answer.reason.starts_with(STEERING), at == 2, "{site}");
    }
}

#[test]
fn nothing_outside_the_list_is_held() {
    let quiet = answer(&call("route-quiet", "1", SCRIPT, script("1")), allowed());
    assert_eq!(quiet.reason, "native test");
    // A team's own ask, a changed tool, a block and another review stay what they are.
    for (at, before) in [
        review("require-reapproval", "native_mcp_tool_review"),
        review("review", "native_browser_reapproval_required"),
        review("review", "provider_review"),
        review("block", "native_mcp_tool_review"),
    ]
    .into_iter()
    .enumerate()
    {
        let payload = call("route-other", &at.to_string(), SCRIPT, script("1"));
        assert_eq!(answer(&payload, before.clone()), before);
    }
    let batch = json!({"actions": [
        {"name": "javascript_tool", "input": script("1")},
        {"name": "computer", "input": {"action": "left_click", "coordinate": [1, 2], "tabId": 1}},
    ]});
    for (at, (tool, input)) in [
        (
            "navigate",
            json!({"tabId": 1, "url": "https://docs.example/"}),
        ),
        (
            "computer",
            json!({"action": "left_click", "coordinate": [1, 2], "tabId": 1}),
        ),
        (
            "computer",
            json!({"action": "type", "text": "hello", "tabId": 1}),
        ),
        (
            "form_input",
            json!({"ref": "ref_1", "value": "hello", "tabId": 1}),
        ),
        ("read_page", json!({"tabId": 1})),
        ("browser_batch", batch),
        ("javascript_tool", script("document.cookie")),
    ]
    .into_iter()
    .enumerate()
    {
        let tool = format!("mcp__claude-in-chrome__{tool}");
        let answer = asked("route-tools", &at.to_string(), &tool, input);
        assert_eq!(answer.reason, "ordinary review", "{tool}");
    }
}

#[test]
fn a_call_without_a_session_is_not_held() {
    let mut payload = call("", "1", SCRIPT, script("1"));
    payload.as_object_mut().expect("call").remove("session_id");
    let answer = answer(&payload, review("review", "native_mcp_tool_review"));
    assert_eq!(answer.reason, "ordinary review");
}

#[test]
fn a_step_that_ran_was_no_hold() {
    // A saved approval answers after this rule, so the held call can still run.
    let session = "route-ran";
    for (at, site) in ["one", "two", "three", "four"].iter().enumerate() {
        opened(session, &format!("https://{site}.example/"));
        let id = at.to_string();
        let answer = asked(session, &id, SCRIPT, script("document.title"));
        assert!(held(&answer), "{site}: {}", answer.reason);
        let mut ran = call(session, &id, SCRIPT, script("document.title"));
        ran["hook_event_name"] = json!("PostToolUse");
        ran["tool_response"] = json!("title");
        let nothing = json!({});
        super::super::feed::note(&envelope(ran), "claude-code", "PostToolUse", &nothing);
    }
}
