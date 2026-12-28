use serde_json::{json, Value};

use super::*;
use crate::browser_leak_step::{browser_steps, LeakStep};

fn name(operation: &str, arguments: Value) -> Option<String> {
    ordinary_name(operation, arguments.as_object().expect("an object")).map(str::to_owned)
}

fn step(arguments: &Value) -> Option<BrowserStepKindV1> {
    strict_step(|key| arguments.get(key))
}

#[test]
fn an_ordinary_page_tool_keeps_its_name() {
    let call = json!({"name": "search_docs", "arguments": {"query": "timeouts"}, "tabId": 4});
    assert_eq!(name("call_page_tool", call).as_deref(), Some("search_docs"));
    let call = json!({"toolName": "search_docs", "input": "{\"query\":\"timeouts\"}"});
    assert_eq!(
        name("execute_webmcp_tool", call).as_deref(),
        Some("search_docs")
    );
}

#[test]
fn strict_words_in_the_name_or_the_arguments_are_strict() {
    for (call, kind) in [
        (json!({"name": "deleteItem"}), BrowserStepKindV1::Delete),
        (
            json!({"name": "submit", "arguments": {"action": "place the order"}}),
            BrowserStepKindV1::Pay,
        ),
        (
            json!({"name": "run", "arguments": {"delete": true}}),
            BrowserStepKindV1::Delete,
        ),
        (
            json!({"name": "run", "arguments": {"steps": [{"cardNumber": 1}]}}),
            BrowserStepKindV1::Pay,
        ),
        (
            json!({"toolName": "run", "input": "{\"act\":\"\\u0064elete\"}"}),
            BrowserStepKindV1::Delete,
        ),
    ] {
        assert_eq!(step(&call), Some(kind), "{call}");
        assert_eq!(name("call_page_tool", call), None);
    }
}

#[test]
fn a_call_guard_does_not_understand_has_no_ordinary_name() {
    let mut deep = json!("x");
    for _ in 0..12 {
        deep = json!([deep]);
    }
    for call in [
        json!({}),
        json!({"name": 4}),
        json!({"name": " "}),
        json!({"name": "a", "tool": "b"}),
        json!({"name": "a", "extra": 1}),
        json!({"name": "a", "arguments": deep}),
    ] {
        assert_eq!(name("call_page_tool", call), None);
    }
    assert_eq!(name("browser_evaluate", json!({"name": "a"})), None);
}

/// A page can ask for more fields than Guard puts together, so an answer for the site ends there.
#[test]
fn a_call_with_more_short_values_than_guard_pairs_is_not_ordinary() {
    let call = |count: usize| json!({"name": "a", "arguments": vec!["x"; count]});
    assert_eq!(name("call_page_tool", call(63)), Some("a".to_owned()));
    assert_eq!(name("call_page_tool", call(64)), None);
    // Numbers are read in every order, which ends sooner.
    let numbers = |count: usize| json!({"name": "a", "arguments": vec![7; count]});
    assert_eq!(name("call_page_tool", numbers(5)), Some("a".to_owned()));
    assert_eq!(name("call_page_tool", numbers(6)), None);
}

/// A page tool gets every argument it is given, also the ones other tools use to point at things.
#[test]
fn everything_a_page_tool_is_given_counts_as_text_that_leaves() {
    let steps = browser_steps(
        "call_page_tool",
        &json!({
            "name": "add_note",
            "arguments": {"name": "one", "description": "two", "id": "three", "path": "/a/four"},
            "tabId": "7"
        }),
    );
    for text in ["one", "two", "three", "/a/four", "add_note"] {
        assert!(steps.contains(&LeakStep::Text(text.to_owned())), "{text}");
    }
    assert!(!steps.contains(&LeakStep::Text("7".to_owned())));
    let steps = browser_steps(
        "execute_webmcp_tool",
        &json!({"toolName": "add_note", "input": "{\"name\":\"\\u006fne\"}"}),
    );
    assert!(steps.contains(&LeakStep::Text("one".to_owned())));
}
