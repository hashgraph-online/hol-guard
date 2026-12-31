use serde_json::{json, Map, Value};

use super::args::{parse, Action, Parsed};
use super::{execute, render, state_command};

const PLAYWRIGHT: &str = "browser.playwright-mcp";

fn words(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

/// Run `browser` with `items`; the exit code, standard output and standard error.
fn run(items: &[&str]) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = execute(&words(items), &mut out, &mut err);
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap_or_default();
    (code, text(out), text(err))
}

fn object(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

#[test]
fn state_commands_go_to_browser_state_after_the_guard_home() {
    assert!(state_command(&words(&[
        "--guard-home",
        "/g",
        "sites",
        "list"
    ])));
    assert!(state_command(&words(&[
        "--guard-home=/g",
        "grants",
        "--help"
    ])));
    assert!(state_command(&words(&["status"])));
    assert!(state_command(&words(&["asks", "--json"])));
    assert!(state_command(&words(&[
        "--guard-home",
        "/g",
        "--json",
        "status"
    ])));
    assert!(state_command(&words(&["--yes", "sites", "forget", "x"])));
    assert!(state_command(&words(&["--forget", "state"])));
    assert!(!state_command(&words(&["--json", "explain"])));
    assert!(!state_command(&words(&["--guard-home", "/g", "explain"])));
    assert!(!state_command(&words(&["report-prompt", "status"])));
    assert!(!state_command(&words(&["--guard-home"])));
}

#[test]
fn explain_reads_options_in_any_order_with_inline_values() {
    let parsed = parse(&words(&[
        "--guard-home",
        "/g",
        "explain",
        "--tool=browser_snapshot",
        "--json",
        "--args",
        "{\"depth\": 2}",
        "--driver",
        PLAYWRIGHT,
    ]));
    let Ok(Parsed::Run(command)) = parsed else {
        panic!("explain parses: {parsed:?}");
    };
    assert!(command.json);
    assert_eq!(command.guard_home.as_deref(), Some("/g"));
    assert_eq!(
        command.action,
        Action::Explain {
            driver: PLAYWRIGHT.to_owned(),
            tool: "browser_snapshot".to_owned(),
            arguments: "{\"depth\": 2}".to_owned(),
            card: false,
        }
    );
}

#[test]
fn explain_names_every_missing_option_and_refuses_stray_ones() {
    let (code, out, err) = run(&["explain"]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(err.contains("required: --driver, --tool"), "{err}");
    let (code, _, err) = run(&["explain", "--driver", PLAYWRIGHT, "--tool", "t", "--yes"]);
    assert_eq!(code, 2);
    assert!(err.contains("unrecognized arguments: --yes"), "{err}");
    let (code, _, err) = run(&["teleport"]);
    assert_eq!(code, 2);
    assert!(err.contains("invalid choice: 'teleport'"), "{err}");
}

#[test]
fn help_is_per_command_and_needs_nothing_else() {
    let (code, out, _) = run(&["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("report-prompt  Print an anonymized case skeleton"));
    let (_, out, _) = run(&["explain", "-h"]);
    assert!(out.contains("--driver DRIVER"));
    let (_, out, _) = run(&["report-prompt", "--help"]);
    assert!(out.contains("REQUEST_ID"));
}

#[test]
fn a_shipped_profile_explains_a_read_and_a_script() {
    let (code, out, _) = run(&[
        "explain",
        "--driver",
        PLAYWRIGHT,
        "--tool",
        "browser_snapshot",
        "--json",
    ]);
    assert_eq!(code, 0);
    let answer = object(serde_json::from_str(&out).unwrap_or(Value::Null));
    assert!(!answer.contains_key("ok"));
    assert_eq!(answer["action"]["intent"], json!("browser.inspect"));
    assert_eq!(answer["grant"]["eligible"], json!(true));
    let (code, out, _) = run(&[
        "explain",
        "--driver",
        PLAYWRIGHT,
        "--tool",
        "browser_evaluate",
        "--args",
        "{\"function\": \"() => 1\"}",
        "--json",
    ]);
    assert_eq!(code, 0);
    let answer = object(serde_json::from_str(&out).unwrap_or(Value::Null));
    assert_eq!(answer["grant"]["eligible"], json!(false));
    assert!(!matches!(
        answer["decision"]["action"].as_str(),
        Some("allow" | "warn")
    ));
}

#[test]
fn the_text_answer_names_the_action_decision_and_grant() {
    let (code, out, _) = run(&[
        "explain",
        "--driver",
        PLAYWRIGHT,
        "--tool",
        "browser_snapshot",
    ]);
    assert_eq!(code, 0);
    assert!(out.starts_with("browser_snapshot on "), "{out}");
    assert!(out.contains("  intent: browser.inspect\n"), "{out}");
    assert!(out.contains("Default decision: "), "{out}");
    assert!(
        out.contains("A temporary browser grant can cover this call ("),
        "{out}"
    );
}

#[test]
fn arguments_that_are_not_an_object_are_refused_before_the_projection() {
    for raw in ["{", "null", "[1]", "\"text\""] {
        let (code, out, _) = run(&[
            "explain", "--driver", PLAYWRIGHT, "--tool", "t", "--args", raw, "--json",
        ]);
        let answer = object(serde_json::from_str(&out).unwrap_or(Value::Null));
        assert_eq!(
            (code, &answer["error"]["code"]),
            (2, &json!("arguments_invalid"))
        );
    }
    let (code, out, err) = run(&[
        "explain", "--driver", PLAYWRIGHT, "--tool", "t", "--args", "null",
    ]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(err.starts_with("arguments_invalid: "), "{err}");
    let long = format!("{{\"a\": \"{}\"}}", "x".repeat(64 * 1024));
    let (_, _, err) = run(&[
        "explain", "--driver", PLAYWRIGHT, "--tool", "t", "--args", &long,
    ]);
    assert!(
        err.starts_with("arguments_invalid: --args is too long."),
        "{err}"
    );
}

#[test]
fn an_unknown_profile_names_the_shipped_ones() {
    let (code, out, _) = run(&[
        "explain",
        "--driver",
        "browser.example",
        "--tool",
        "open",
        "--json",
    ]);
    assert_eq!(code, 2);
    let answer = object(serde_json::from_str(&out).unwrap_or(Value::Null));
    let message = answer["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("Shipped profiles: "), "{message}");
    assert!(message.contains(PLAYWRIGHT), "{message}");
}

#[test]
fn report_prompt_needs_a_guard_home_and_reports_a_missing_approval() {
    let (code, out, _) = run(&["report-prompt", "req-1", "--json"]);
    let answer = object(serde_json::from_str(&out).unwrap_or(Value::Null));
    assert_eq!(
        (code, &answer["error"]["code"]),
        (2, &json!("guard_home_invalid"))
    );
    let (code, _, err) = run(&["report-prompt", "--json", "req-1", "extra"]);
    assert_eq!(code, 2);
    assert!(err.contains("unrecognized arguments: extra"), "{err}");
    let home = tempfile::tempdir().expect("temp home");
    let home_text = home.path().display().to_string();
    let (code, _, err) = run(&["--guard-home", &home_text, "report-prompt", "req-1"]);
    assert_eq!(code, 2);
    assert!(!err.is_empty());
}

#[test]
fn why_reads_a_request_id_or_last_and_has_its_own_help() {
    let parsed = parse(&words(&["why", "last", "--json"])).unwrap();
    let Parsed::Run(command) = parsed else {
        panic!("not a run")
    };
    assert!(command.json);
    assert_eq!(
        command.action,
        Action::Why {
            request_id: "last".to_owned()
        }
    );
    let (code, _, err) = run(&["why"]);
    assert_eq!(code, 2);
    assert!(err.contains("required: request_id"), "{err}");
    let (_, out, _) = run(&["--help"]);
    assert!(
        out.contains("why            Explain why Guard asked"),
        "{out}"
    );
    let (_, out, _) = run(&["why", "--help"]);
    assert!(out.starts_with("usage: hol-guard browser why {REQUEST_ID,last}"));
    let home = tempfile::tempdir().expect("temp home");
    let home_text = home.path().display().to_string();
    let (code, out, _) = run(&["--guard-home", &home_text, "why", "last", "--json"]);
    let answer = object(serde_json::from_str(&out).unwrap_or(Value::Null));
    assert_eq!(
        (code, &answer["error"]["code"]),
        (2, &json!("request_not_found"))
    );
}

#[test]
fn the_why_text_names_the_rule_each_fact_source_and_the_quiet_path() {
    let answer = object(json!({
        "request_id": "req-1",
        "harness": "codex",
        "status": "pending",
        "rule": {"action": "review", "source": "approval_requests.policy_action"},
        "facts": [{"name": "site", "value": "shop.example.test", "source": "intent.target_domain"}],
        "reasons": [{"code": "browser_interaction", "why": "Clicks.", "quieter": "Grant it."}],
        "other_codes": ["secret_access"],
    }));
    let text = render::why(&answer);
    assert!(
        text.starts_with("Browser review req-1 (codex, pending)\n"),
        "{text}"
    );
    assert!(text.contains("Rule: review (from approval_requests.policy_action)\n"));
    assert!(text.contains("  site: shop.example.test (from intent.target_domain)\n"));
    assert!(text.contains("\nbrowser_interaction\n  Why: Clicks.\n  Quieter: Grant it.\n"));
    assert!(
        text.contains("not browser specific: secret_access."),
        "{text}"
    );
}

#[test]
fn a_held_step_reads_as_held_and_shows_no_empty_facts() {
    let held = json!({"why": "The address holds a file's text.", "change": "Open it."});
    let text = render::why(&object(json!({"held": held, "facts": []})));
    assert!(text.contains("asked nobody.\n  Why: The address holds a file's text.\n"));
    assert!(text.contains("  To allow it: Open it.\n") && !text.contains("Facts:"));
}

#[test]
fn a_report_prints_a_pasteable_block() {
    let answer = object(
        json!({"skeleton": {"tool": "browser_navigate", "origin": {"placeholder": "https://site-a.example.test/"}}}),
    );
    let text = render::report(&answer);
    assert!(text.contains(
        "```json\n{\n  \"origin\": {\n    \"placeholder\": \"https://site-a.example.test/\"\n  },"
    ));
    assert!(text.ends_with("Guard has not sent it anywhere.\n"));
}

#[test]
fn an_unclassified_call_says_so_and_offers_no_grant() {
    let answer = object(json!({
        "driver": {"id": PLAYWRIGHT, "name": "Playwright MCP"},
        "tool": "browser_teleport",
        "action": null,
        "unclassified": "tool_not_listed",
        "decision": {"action": "require-reapproval", "summaryCode": "risk"},
        "grant": {"eligible": false, "category": null},
    }));
    let text = render::explained(&answer);
    assert!(text.contains("  unclassified: tool_not_listed\n"));
    assert!(text.contains("No temporary browser grant can cover this call.\n"));
}

#[test]
fn connect_reads_the_driver_and_harness() {
    let parsed = parse(&words(&[
        "connect",
        "playwright",
        "--harness=codex",
        "--json",
    ]));
    let Ok(Parsed::Run(command)) = parsed else {
        panic!("{parsed:?}");
    };
    assert!(command.json);
    assert_eq!(
        command.action,
        Action::Connect {
            driver: "playwright".to_owned(),
            harness: "codex".to_owned(),
            pin: None,
        }
    );
    let (code, _, err) = run(&["connect", "playwright"]);
    assert_eq!(code, 2);
    assert!(err.contains("required: --harness"), "{err}");
    let (code, _, err) = run(&["connect", "--harness", "codex"]);
    assert_eq!(code, 2);
    assert!(err.contains("required: driver"), "{err}");
    let (code, _, err) = run(&["explain", "--harness", "codex"]);
    assert_eq!(code, 2);
    assert!(err.contains("unrecognized arguments: --harness"), "{err}");
    let (_, out, _) = run(&["connect", "--help"]);
    assert!(
        out.contains("Nothing is written from the terminal"),
        "{out}"
    );
}

#[test]
fn connect_text_hands_over_the_link_and_never_writes() {
    use crate::browser_connect_cli::render as connect_text;
    use crate::browser_driver_connect::{plan, Environment};
    let home = tempfile::tempdir().unwrap();
    let environment = Environment {
        claude_commands: false,
        home: home.path().to_path_buf(),
        variables: std::collections::HashMap::new(),
    };
    let preview = plan("playwright", "claude-code", &environment).unwrap();
    let link =
        "http://127.0.0.1:4781/extensions/browser/connect/browser.playwright-mcp/claude-code";
    let text = connect_text(&preview, Some(link), None);
    assert!(text.contains("Nothing was written."), "{text}");
    assert!(text.contains(link), "{text}");
    assert!(text.contains("Restart Claude Code"), "{text}");
    assert!(text.contains("--isolated"), "{text}");
    assert!(!home.path().join(".claude.json").exists());
    assert!(
        text.contains("does not see your signed-in Chrome tabs"),
        "{text}"
    );
    let reason = "No running HOL Guard service was found for the Guard home x.";
    let offline = connect_text(&preview, None, Some(reason));
    assert!(
        offline.contains("no confirmation link could be made"),
        "{offline}"
    );
    assert!(offline.contains(reason), "{offline}");
    assert!(offline.contains("Connect a driver"), "{offline}");
    assert!(offline.contains("--user-data-dir"), "{offline}");
    assert!(!offline.contains("is not running"), "{offline}");
    // The dashboard connects Playwright MCP only, so another driver is told
    // to rerun the command instead.
    let devtools = plan("chrome-devtools", "codex", &environment).unwrap();
    let other = connect_text(&devtools, None, Some(reason));
    assert!(!other.contains("Connect a driver"), "{other}");
    assert!(other.contains("run this command again"), "{other}");
}

#[test]
fn connect_json_names_why_no_link_was_made() {
    let guard_home = tempfile::tempdir().unwrap();
    let user_home = tempfile::tempdir().unwrap();
    let home = guard_home.path().to_str().unwrap();
    // The settings files come from an empty home, not this host's.
    let environment = crate::browser_driver_connect::Environment {
        claude_commands: false,
        home: user_home.path().to_path_buf(),
        variables: std::collections::HashMap::new(),
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let request = crate::browser_connect_cli::Request {
        driver: "playwright",
        harness: "codex",
        pin: None,
    };
    let code = crate::browser_connect_cli::run_in(
        Some(home),
        &request,
        true,
        (Some(environment), &|_| None),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0);
    let answer: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(answer["written"], false);
    assert!(answer["confirm_url"].is_null(), "{answer}");
    assert_eq!(
        answer["confirm_link_error"]["code"],
        "guard_service_not_found"
    );
    let message = answer["confirm_link_error"]["message"].as_str().unwrap();
    assert!(message.contains("--guard-home"), "{message}");
    assert!(message.contains("hol-guard daemon ensure"), "{message}");
}

#[test]
fn connect_pins_a_version_by_hand_with_its_card() {
    let parsed = parse(&words(&[
        "connect",
        "playwright",
        "--harness",
        "codex",
        "--pin",
        "99.0.0",
    ]));
    let Ok(Parsed::Run(command)) = parsed else {
        panic!("{parsed:?}");
    };
    let Action::Connect { pin, .. } = &command.action else {
        panic!("{command:?}");
    };
    assert_eq!(pin.as_deref(), Some("99.0.0"));
    let guard_home = tempfile::tempdir().unwrap();
    let user_home = tempfile::tempdir().unwrap();
    let home = guard_home.path().to_str().unwrap();
    let environment = || crate::browser_driver_connect::Environment {
        claude_commands: false,
        home: user_home.path().to_path_buf(),
        variables: std::collections::HashMap::new(),
    };
    let driver = crate::browser_driver_connect::driver("playwright").unwrap();
    let document = serde_json::json!({
        "versions": {"99.0.0": {"_npmUser": {"name": "someone-else"},
                                "dist": {"integrity": "sha512-chosen"}}},
        "time": {"99.0.0": "2026-02-01T00:00:00Z"},
    });
    let registry = |_: &crate::browser_driver_connect::Driver| document.as_object().cloned();
    let run_pinned = |version: &str| {
        let request = crate::browser_connect_cli::Request {
            driver: driver.id,
            harness: "codex",
            pin: Some(version),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::browser_connect_cli::run_in(
            Some(home),
            &request,
            true,
            (Some(environment()), &registry),
            &mut out,
            &mut err,
        );
        let answer: serde_json::Value = serde_json::from_slice(&out).unwrap();
        (code, answer)
    };
    let (code, answer) = run_pinned("99.0.0");
    assert_eq!(code, 0, "{answer}");
    assert_eq!(answer["pin"]["version"], "99.0.0");
    assert_eq!(answer["pin"]["integrity"], "sha512-chosen");
    assert_eq!(answer["written"], false);
    assert!(answer["entry"]
        .to_string()
        .contains("@playwright/mcp@99.0.0"));
    // The shipped version's publisher is unknown here, so the card says so.
    assert!(answer["pin"]["warnings"]
        .to_string()
        .contains("does not say who"));
    let (code, answer) = run_pinned("latest");
    assert_eq!(code, 2);
    assert_eq!(answer["error"]["code"], "version_invalid");
}
