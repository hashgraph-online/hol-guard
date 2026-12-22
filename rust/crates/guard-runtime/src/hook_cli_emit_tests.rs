//! The `hol-guard hook` command reads a daemon answer as the Python
//! `emit_hook_review` did. The vectors hold what `_daemon_response_to_native`
//! printed for a bridge-rendered harness and the policy action its exit
//! status followed for every other one.

use std::path::Path;

use serde_json::{json, Value};

use super::{
    cli_hook_emit_document, cli_hook_emit_printed_document, render_request, PrintedDocument,
};

const VECTORS: &str = include_str!("../testdata/hook_cli_emit/vectors.json");

fn field<'a>(case: &'a Value, key: &str) -> &'a str {
    case[key].as_str().expect("vector field")
}

#[test]
fn empty_documents_are_silent_only_when_the_event_cannot_pause() {
    let printed = PrintedDocument { home_dir: None };
    for (event, expected_stdout) in [
        ("Stop", ""),
        ("post_tool_call", ""),
        ("PreToolUse", "{}"),
        ("UserPromptSubmit", "{}"),
    ] {
        let output = cli_hook_emit_printed_document("codex", event, "{}", None, false, &printed)
            .expect("CLI output");
        assert_eq!(output["stdout"], expected_stdout, "{event}");
        assert_eq!(output["exit_code"], 0, "{event}");
    }
}

#[test]
fn lost_document_requires_explicit_delivery_and_cannot_be_an_allow() {
    let mut params = json!({
        "event_name": "PreToolUse",
        "document": true,
        "delivery_failed": true,
    });
    let render = |p: &Value| render_request("cursor", p.as_object().unwrap());
    assert!(render(&params).is_err());
    params["deliver_failure"] = json!(true);
    let reply = render(&params).unwrap();
    assert_eq!(reply["exit_code"], 2);
    let body: Value = serde_json::from_str(reply["stdout"].as_str().unwrap()).unwrap();
    assert_eq!(body["hookSpecificOutput"]["permissionDecision"], "deny");
    params["response_json"] = json!(r#"{"policy_action":"allow"}"#);
    assert!(render(&params).is_err());
}

#[test]
fn opted_in_delivery_refuses_an_oversized_allow_with_the_harness_exit_status() {
    let response_json = json!({
        "policy_action": "allow",
        "reason": "\u{e9}".repeat(600_000),
    })
    .to_string();
    let mut request = json!({
        "event_name": "PreToolUse",
        "response_json": response_json,
        "document": true,
    });
    assert_eq!(
        render_request("cursor", request.as_object().unwrap()),
        Err("native_hook_render_document_too_large"),
    );
    request["deliver_failure"] = json!(true);
    for (harness, exit_code) in [("cursor", 2), ("claude-code", 0)] {
        let rendered = render_request(harness, request.as_object().unwrap()).unwrap();
        assert_eq!(rendered["exit_code"], exit_code);
        assert_eq!(rendered["stderr"], "");
        let stdout: Value = serde_json::from_str(rendered["stdout"].as_str().unwrap()).unwrap();
        assert_eq!(stdout["hookSpecificOutput"]["permissionDecision"], "deny");
    }
}

#[test]
fn every_vector_reads_as_python_read_it() {
    let cases: Value = serde_json::from_str(VECTORS).expect("vectors");
    let cases = cases.as_array().expect("cases");
    assert!(cases.len() >= 20, "vector set shrank");
    for case in cases {
        let document = cli_hook_emit_document(
            field(case, "harness"),
            field(case, "event_name"),
            field(case, "response"),
            None,
            false,
        )
        .unwrap_or_else(|| panic!("no document for {case}"));
        if let Some(action) = case.get("policy_action") {
            assert_eq!(document.get("policy_action"), Some(action), "{case}");
            assert_eq!(document.len(), 1, "{case}");
            continue;
        }
        for key in ["stdout", "stderr", "exit_code"] {
            assert_eq!(document.get(key), case.get(key), "{key} for {case}");
        }
    }
}

#[test]
fn a_lone_surrogate_reason_prints_as_its_escape() {
    let document = cli_hook_emit_document(
        "kimi",
        "PreToolUse",
        r#"{"policy_action":"block","reason":"x\ud800"}"#,
        None,
        false,
    )
    .expect("document");
    assert_eq!(document["exit_code"], 2);
    assert_eq!(document["stderr"], "x\\ud800");
    assert!(document["stdout"]
        .as_str()
        .expect("stdout")
        .contains(r#""permissionDecisionReason":"x\ud800""#));
}

#[test]
fn muse_cli_prints_a_deny_and_stays_silent_on_allow() {
    for bridge in [false, true] {
        let allowed = cli_hook_emit_document(
            "muse",
            "PreToolUse",
            r#"{"policy_action":"allow"}"#,
            None,
            bridge,
        )
        .expect("Muse allow output");
        assert_eq!(
            Value::Object(allowed),
            serde_json::json!({"stdout": "", "stderr": "", "exit_code": 0})
        );

        let denied = cli_hook_emit_document(
            "muse",
            "PreToolUse",
            r#"{"policy_action":"block","reason":"caf\u00e9"}"#,
            None,
            bridge,
        )
        .expect("Muse deny output");
        let stdout = denied["stdout"].as_str().expect("Muse stdout");
        let wire: Value = serde_json::from_str(stdout).expect("Muse JSON");
        assert!(stdout.is_ascii());
        assert_eq!(wire["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(
            wire["hookSpecificOutput"]["permissionDecisionReason"],
            "café"
        );
        assert_eq!(denied["stderr"], "");
        assert_eq!(denied["exit_code"], 0);
    }
}

#[test]
fn qoder_cli_denies_every_review_tier_it_cannot_ask_about() {
    // Qoder honors allow/deny only and cannot ask in chat, so a review-tier
    // verdict must deny and open the approval center. The "ask"/"block" words
    // other harnesses read would be ignored here and let the call through.
    for (event, response, top_level) in [
        (
            "PreToolUse",
            r#"{"policy_action":"review","reason":"needs approval"}"#,
            false,
        ),
        (
            "PreToolUse",
            r#"{"policy_action":"require-reapproval","reason":"again"}"#,
            false,
        ),
        (
            "PreToolUse",
            r#"{"policy_action":"sandbox-required","reason":"sandbox"}"#,
            false,
        ),
        (
            "PreToolUse",
            r#"{"policy_action":"review","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#,
            false,
        ),
        (
            "UserPromptSubmit",
            r#"{"policy_action":"review","decision":"block","reason":"x"}"#,
            true,
        ),
    ] {
        let document = cli_hook_emit_document("qoder", event, response, None, false)
            .unwrap_or_else(|| panic!("no qoder document for {response}"));
        assert_eq!(document["exit_code"], 0, "{response}");
        assert_eq!(document["stderr"], "", "{response}");
        let wire: Value =
            serde_json::from_str(document["stdout"].as_str().expect("stdout")).expect("qoder JSON");
        let decision = if top_level {
            wire["decision"].as_str()
        } else {
            wire["hookSpecificOutput"]["permissionDecision"].as_str()
        };
        assert_eq!(decision, Some("deny"), "{response}");
    }

    let allowed = cli_hook_emit_document(
        "qoder",
        "PreToolUse",
        r#"{"policy_action":"allow","reason":"ok"}"#,
        None,
        false,
    )
    .expect("qoder allow");
    let wire: Value =
        serde_json::from_str(allowed["stdout"].as_str().expect("stdout")).expect("allow JSON");
    assert_eq!(wire["hookSpecificOutput"]["permissionDecision"], "allow");
    assert_eq!(allowed["exit_code"], 0);
}

#[test]
fn hermes_cli_keeps_the_resident_verdict_and_exit_status() {
    for response in [
        r#"{}"#,
        r#"{"policy_action":"warn","reason":"café"}"#,
        r#"{"decision":"allow","action":"block","message":"cleared"}"#,
        r#"{"hookSpecificOutput":{"permissionDecision":"ask","permissionDecisionReason":"review"}}"#,
        r#"{"policy_action":"\u001callow","reason":"control whitespace"}"#,
    ] {
        let reply = cli_hook_emit_document("hermes", "PreToolUse", response, None, false)
            .expect("Hermes output");
        let response = serde_json::from_str(response).expect("daemon response");
        let (expected, exit_code) =
            guard_command::hook_responses::hermes::bridge_response(&response);
        let stdout = reply["stdout"].as_str().expect("Hermes stdout");
        assert!(stdout.is_ascii());
        assert_eq!(
            serde_json::from_str::<Value>(stdout).expect("Hermes JSON"),
            Value::Object(expected)
        );
        assert_eq!(reply["stderr"], "");
        assert_eq!(reply["exit_code"], exit_code);
    }
}

#[test]
fn an_unreadable_answer_has_no_document() {
    for (harness, text) in [
        ("kimi", "[]"),
        ("codex", "not json"),
        ("hermes", r#"{"policy_action":"allow","reason":"\ud800"}"#),
        ("muse", r#"{"policy_action":"allow","reason":"\ud800"}"#),
        // Python would print a list reason through `repr`; the caller fails
        // closed instead of guessing that text.
        ("kimi", r#"{"policy_action":"block","reason":["a"]}"#),
    ] {
        assert!(
            cli_hook_emit_document(harness, "PreToolUse", text, None, false).is_none(),
            "{harness} {text}"
        );
    }
}

#[test]
fn grok_reads_an_empty_answer_by_event() {
    for (event, exit_code) in [
        ("SessionStart", 0),
        ("UserPromptSubmit", 0),
        ("PreToolUse", 2),
    ] {
        let document = cli_hook_emit_document("grok", event, "{}", None, false).expect("document");
        assert_eq!(document["exit_code"], exit_code, "{event}");
    }
}

#[test]
fn an_authority_block_names_the_store_the_command_reads() {
    // The printer reads the daemon's answer for a `hol-guard hook` call that
    // named a store of its own. A person who pastes the bare command into a
    // shell repairs the default install while this one stays blocked, so the
    // recovery line has to carry the store back out.
    let reason =
        r#"{"policy_action":"block","reason":"blocked by the native command extension policy"}"#;
    let named = cli_hook_emit_document(
        "zcode",
        "PreToolUse",
        reason,
        Some(Path::new("/synthetic/guards/ci")),
        false,
    )
    .expect("document");
    let printed = format!(
        "{}{}",
        named["stdout"].as_str().expect("stdout"),
        named["stderr"].as_str().expect("stderr")
    );
    assert!(
        printed.contains("command --guard-home /synthetic/guards/ci controls recover-authority"),
        "{printed}"
    );

    let unnamed =
        cli_hook_emit_document("zcode", "PreToolUse", reason, None, false).expect("document");
    let printed = format!(
        "{}{}",
        unnamed["stdout"].as_str().expect("stdout"),
        unnamed["stderr"].as_str().expect("stderr")
    );
    assert!(
        printed.contains("Run `hol-guard command controls recover-authority`"),
        "{printed}"
    );
    assert!(!printed.contains("--guard-home"), "{printed}");
}

const BRIDGE_VECTORS: &str = include_str!("../testdata/hook_cli_emit/bridge_vectors.json");

#[test]
fn the_bounded_bridge_prints_what_python_printed() {
    // `_daemon_response_to_native` rendered the daemon's hook answer for
    // every harness the Python bounded bridge launches; Codex, Pi, OMP and
    // Grok had no native reading before this one.
    let vectors: Value = serde_json::from_str(BRIDGE_VECTORS).expect("vectors");
    let cases = vectors["render"].as_array().expect("cases");
    assert!(cases.len() >= 2000, "vector set shrank");
    for case in cases {
        let document = cli_hook_emit_document(
            field(case, "harness"),
            field(case, "event"),
            field(case, "response"),
            None,
            true,
        )
        .unwrap_or_else(|| panic!("no document for {case}"));
        for key in ["stdout", "stderr", "exit_code"] {
            assert_eq!(document.get(key), case.get(key), "{key} for {case}");
        }
    }
}

#[test]
fn the_bounded_bridge_writes_copilot_through_the_generic_renderer() {
    // The native bridge renders Copilot's answer without the `hol-guard
    // hook` shortcut for its permission document; the Python bridge does
    // the same, so both print one thing for one answer.
    let answer = r#"{"behavior":"deny","policy_action":"block","reason":"nope"}"#;
    let hook = cli_hook_emit_document("copilot", "PermissionRequest", answer, None, false)
        .expect("hook document");
    let bridge = cli_hook_emit_document("copilot", "PermissionRequest", answer, None, true)
        .expect("bridge document");
    assert_eq!(hook["stdout"], answer);
    assert_ne!(bridge["stdout"], hook["stdout"]);
    assert!(bridge["stdout"]
        .as_str()
        .expect("stdout")
        .contains(r#""permissionDecision":"deny""#));
}

#[test]
fn a_bridge_answer_for_any_harness_carries_its_output() {
    let document = cli_hook_emit_document(
        "codex",
        "PreToolUse",
        r#"{"policy_action":"allow"}"#,
        None,
        true,
    )
    .expect("document");
    assert!(document.contains_key("stdout"));
    assert!(!document.contains_key("policy_action"));
}
