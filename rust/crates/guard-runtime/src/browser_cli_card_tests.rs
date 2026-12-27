//! `hol-guard browser explain --card` (BPN-T053): the approval card a call would get, as text.

use serde_json::{json, Map, Value};

use super::execute;

const PLAYWRIGHT: &str = "browser.playwright-mcp";

fn run(items: &[&str]) -> (i32, String, String) {
    let words: Vec<String> = items.iter().map(|item| (*item).to_owned()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = execute(&words, &mut out, &mut err);
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap_or_default();
    (code, text(out), text(err))
}

fn object(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

#[test]
fn explain_card_prints_the_card_a_benign_and_a_dangerous_call_get() {
    let (code, out, _) = run(&[
        "explain",
        "--driver",
        PLAYWRIGHT,
        "--tool",
        "browser_navigate",
        "--args",
        "{\"url\": \"https://docs.example.test/guide\"}",
        "--card",
    ]);
    assert_eq!(code, 0);
    assert!(
        out.starts_with("The agent wants to open docs.example.test\n"),
        "{out}"
    );
    assert!(out.contains("  Site: https://docs.example.test\n"), "{out}");
    assert!(
        out.contains("If you allow: the browser opens this page."),
        "{out}"
    );
    assert!(
        out.contains(
            "Choices: Allow once | Always allow opening pages on docs.example.test | Don't allow\n"
        ),
        "{out}"
    );
    let (code, out, _) = run(&[
        "explain",
        "--driver",
        PLAYWRIGHT,
        "--tool",
        "browser_evaluate",
        "--args",
        "{\"function\": \"() => document.cookie\"}",
        "--card",
    ]);
    assert_eq!(code, 0);
    assert!(
        out.contains("If you allow: the script runs on this page."),
        "{out}"
    );
    assert!(out.contains("Default decision: "), "{out}");
    assert!(!out.contains("Default decision: allow"), "{out}");
}

#[test]
fn explain_card_json_carries_the_card_and_plain_explain_does_not() {
    let args = [
        "explain",
        "--driver",
        PLAYWRIGHT,
        "--tool",
        "browser_navigate",
        "--args",
        "{\"url\": \"https://docs.example.test/\"}",
        "--json",
    ];
    let (_, out, _) = run(&args);
    let plain = object(serde_json::from_str(&out).unwrap_or(Value::Null));
    assert!(!plain.contains_key("card"));
    let mut with_card = args.to_vec();
    with_card.push("--card");
    let (code, out, _) = run(&with_card);
    assert_eq!(code, 0);
    let answer = object(serde_json::from_str(&out).unwrap_or(Value::Null));
    assert_eq!(
        answer["card"]["always_allow_label"],
        json!("Always allow opening pages on docs.example.test")
    );
    assert_eq!(
        answer["card"]["choices"],
        json!(["allow_once", "always_allow", "deny"])
    );
}

#[test]
fn explain_card_on_an_unlisted_tool_says_there_is_no_card() {
    let (code, out, _) = run(&[
        "explain",
        "--driver",
        PLAYWRIGHT,
        "--tool",
        "browser_not_a_listed_tool",
        "--card",
    ]);
    assert_eq!(code, 0);
    assert!(
        out.starts_with("No card: Guard does not classify this call"),
        "{out}"
    );
}

#[test]
fn card_is_an_explain_option_only() {
    let (code, _, err) = run(&["why", "last", "--card"]);
    assert_eq!(code, 2);
    assert!(err.contains("unrecognized arguments: --card"), "{err}");
}
