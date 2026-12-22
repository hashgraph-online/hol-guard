//! Gemini's prompt hook carries CIGAR's note and nothing else.

use serde_json::{json, Value};

use super::*;
use crate::bounded_hook_bridge::prepare;

fn prepared(input: &Value) -> Prepared {
    prepare(input.to_string().as_bytes()).expect("a Gemini hook prepares")
}

fn answer(value: Value) -> Vec<(String, PyVal)> {
    match pyjson::parse_mapping_lone_surrogates(&value.to_string())
        .unwrap()
        .value
    {
        PyVal::Dict(entries) => entries,
        _ => panic!("object"),
    }
}

fn stdout_json(rendered: &Rendered) -> Value {
    serde_json::from_str(&rendered.stdout).unwrap()
}

#[test]
fn before_agent_asks_as_a_prompt_that_takes_context() {
    let mut hook = prepared(&json!({
        "hook_event_name": "BeforeAgent", "prompt": "fix the cart", "cwd": "/w"
    }));
    assert_eq!(hook.event_name, "BeforeAgent");
    apply(HARNESS, &mut hook);
    assert_eq!(hook.event_name, "UserPromptSubmit");
    let sent: Value = serde_json::from_str(&hook.data).unwrap();
    assert_eq!(sent["hook_event_name"], "UserPromptSubmit");
    assert_eq!(sent["guard_prompt_context"], true);
    assert_eq!(sent["prompt"], "fix the cart");
}

#[test]
fn other_apps_and_other_gemini_events_are_left_as_they_came() {
    let input = json!({"hook_event_name": "BeforeAgent", "prompt": "p"});
    let mut other = prepared(&input);
    let before = other.data.clone();
    apply("devin", &mut other);
    assert_eq!(other.data, before);
    let mut tool = prepared(&json!({"hook_event_name": "BeforeTool", "tool_name": "x"}));
    let before = tool.data.clone();
    apply(HARNESS, &mut tool);
    assert_eq!(tool.data, before);
    assert_eq!(tool.event_name, "BeforeTool");
}

#[test]
fn only_the_note_reaches_gemini_and_never_a_verdict() {
    let rendered = render(
        &answer(json!({
            "policy_action": "block",
            "decision": "block",
            "reason": "held",
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": "cart.py:12 total()"
            }
        })),
        false,
    );
    assert_eq!(rendered.exit_code, 0);
    assert_eq!(
        stdout_json(&rendered),
        json!({"hookSpecificOutput": {
            "hookEventName": "BeforeAgent",
            "additionalContext": "cart.py:12 total()"
        }})
    );
}

#[test]
fn a_block_without_a_note_adds_nothing() {
    let rendered = render(
        &answer(json!({"decision": "block", "reason": "held"})),
        false,
    );
    assert_eq!((rendered.stdout.as_str(), rendered.exit_code), ("{}", 0));
}

#[test]
fn failures_and_paused_answers_reduce_to_the_note() {
    let failed = only_note(&Route::Fail {
        event_name: "UserPromptSubmit".to_owned(),
        unmap: false,
    });
    assert_eq!((failed.stdout.as_str(), failed.exit_code), ("{}", 0));
    let refused = only_note(&Route::Refuse {
        event_name: "PreToolUse".to_owned(),
        reason: "too big",
        unmap: false,
    });
    assert_eq!(refused.stdout, "{}");
    let blocked = only_note(&Route::Respond {
        stdout: r#"{"decision":"block","reason":"x"}"#.to_owned(),
        stderr: "blocked".to_owned(),
        exit_code: 2,
    });
    assert_eq!((blocked.stdout.as_str(), blocked.exit_code), ("{}", 0));
    let noted = only_note(&Route::Respond {
        stdout: r#"{"hookSpecificOutput":{"additionalContext":"n"}}"#.to_owned(),
        stderr: String::new(),
        exit_code: 0,
    });
    assert_eq!(
        stdout_json(&noted)["hookSpecificOutput"]["additionalContext"],
        "n"
    );
}
