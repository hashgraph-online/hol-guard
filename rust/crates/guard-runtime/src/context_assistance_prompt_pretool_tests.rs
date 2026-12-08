use std::path::PathBuf;

use guard_contracts::GuardHookEnvelopeV2;
use serde_json::json;

use super::super::seen::{self, Session, Span};
use super::{
    allows_pretool_context, allows_prompt_staging, clear, clear_scope, deliver, savings_payload,
    stage, staging_response, uses_handoff, StagedContext,
};

fn envelope(session_id: Option<&str>, cwd: &str) -> GuardHookEnvelopeV2 {
    let mut raw = json!({"cwd": cwd});
    if let Some(id) = session_id {
        raw["session_id"] = json!(id);
    }
    serde_json::from_value(json!({
        "schema": "guard-hook-envelope-v2",
        "harness": "grok",
        "event": "PreToolUse",
        "raw_payload": raw,
        "deadline_budget_ms": 17_000,
        "policy_generation": 1,
        "policy_snapshot": {},
        "source": {
            "guard_home": "/tmp/.hol-guard",
            "home_dir": "/tmp",
            "cwd": cwd
        }
    }))
    .unwrap()
}

fn allow_reply() -> serde_json::Value {
    json!({
        "decision": "allow",
        "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}
    })
}

fn empty_context(root: &str) -> StagedContext {
    StagedContext {
        project_root: Some(PathBuf::from(root)),
        session: None,
        spans: Vec::new(),
        shown: Vec::new(),
    }
}

#[test]
fn stages_once_and_delivers_on_first_allowed_pretool_only() {
    let tmp = tempfile::tempdir().unwrap();
    let guard_home = tmp.path();
    let prompt_env = envelope(Some("grok-sess-1"), "/repo");

    assert!(uses_handoff("grok"));
    assert!(!uses_handoff("claude-code"));
    assert!(allows_prompt_staging(&json!({})));
    assert!(!allows_prompt_staging(&json!({"decision": "block"})));
    assert!(allows_prompt_staging(&staging_response()));

    let session = Session {
        root: PathBuf::from("/repo"),
        app: "grok".to_owned(),
        id: "grok-sess-1".to_owned(),
    };
    let span = Span::new("src/lib.rs", 1, 10, "fn sample() {}");
    // Simulate staging: rollback keeps excerpts unseen until delivery.
    seen::remember(&session, std::slice::from_ref(&span));
    let deferred = seen::rollback_and_take(&session, &[]);
    assert_eq!(deferred, vec![span.clone()]);
    assert!(seen::earlier(&session).is_empty());

    stage(
        guard_home,
        &prompt_env,
        "grok",
        Some("/repo"),
        "HOL Guard CIGAR mapped this request".to_owned(),
        35,
        StagedContext {
            project_root: Some(PathBuf::from("/repo")),
            session: Some(session.clone()),
            spans: deferred,
            shown: vec!["src/lib.rs".to_owned()],
        },
    );

    // A denied PreToolUse must neither receive nor consume the staged note.
    let mut denied = json!({
        "decision": "deny",
        "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny"}
    });
    assert!(!allows_pretool_context(&denied));
    deliver(
        &mut denied,
        &prompt_env,
        "grok",
        guard_home,
        Some("/repo"),
        |_| true,
    );
    assert!(denied["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());
    assert!(seen::earlier(&session).is_empty());

    // The first allowed PreToolUse receives the staged note and marks spans seen.
    let mut allowed_first = allow_reply();
    assert!(allows_pretool_context(&allowed_first));
    deliver(
        &mut allowed_first,
        &prompt_env,
        "grok",
        guard_home,
        Some("/repo"),
        |root| root == Some(std::path::Path::new("/repo")),
    );
    assert_eq!(
        allowed_first["hookSpecificOutput"]["additionalContext"],
        "HOL Guard CIGAR mapped this request"
    );
    assert_eq!(seen::earlier(&session), vec![span]);

    // Subsequent tool calls in the same turn do not repeat the note.
    let mut allowed_second = allow_reply();
    deliver(
        &mut allowed_second,
        &prompt_env,
        "grok",
        guard_home,
        Some("/repo"),
        |_| true,
    );
    assert!(allowed_second["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());
}

#[test]
fn revoked_context_discards_note_and_clear_scope_drops_previous_turn() {
    let tmp = tempfile::tempdir().unwrap();
    let guard_home = tmp.path();
    let env = envelope(Some("grok-sess-2"), "/repo");

    // If project context is turned off before PreToolUse, discard the staged note.
    let session = Session {
        root: PathBuf::from("/repo"),
        app: "grok".to_owned(),
        id: "grok-sess-2".to_owned(),
    };
    let span = Span::new("src/secret.rs", 1, 5, "const X: i32 = 1;");
    stage(
        guard_home,
        &env,
        "grok",
        Some("/repo"),
        "revoked note".to_owned(),
        12,
        StagedContext {
            project_root: Some(PathBuf::from("/repo")),
            session: Some(session.clone()),
            spans: vec![span],
            shown: vec!["src/secret.rs".to_owned()],
        },
    );
    let mut revoked = allow_reply();
    deliver(
        &mut revoked,
        &env,
        "grok",
        guard_home,
        Some("/repo"),
        |_| false,
    );
    assert!(revoked["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());
    assert!(seen::earlier(&session).is_empty());

    // Once discarded, a later PreToolUse cannot resurrect it even if re-enabled.
    let mut later = allow_reply();
    deliver(&mut later, &env, "grok", guard_home, Some("/repo"), |_| {
        true
    });
    assert!(later["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());

    // A new turn's clear_scope drops an unconsumed note even when lookup is empty.
    stage(
        guard_home,
        &env,
        "grok",
        Some("/repo"),
        "stale turn note".to_owned(),
        15,
        empty_context("/repo"),
    );
    clear_scope(guard_home, &env, "grok", Some("/repo"));
    let mut after_empty_turn = allow_reply();
    deliver(
        &mut after_empty_turn,
        &env,
        "grok",
        guard_home,
        Some("/repo"),
        |_| true,
    );
    assert!(after_empty_turn["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());

    // Session reset clear() also drops pending notes.
    stage(
        guard_home,
        &env,
        "grok",
        Some("/repo"),
        "before reset".to_owned(),
        12,
        empty_context("/repo"),
    );
    clear("grok", "grok-sess-2");
    let mut after_clear = allow_reply();
    deliver(
        &mut after_clear,
        &env,
        "grok",
        guard_home,
        Some("/repo"),
        |_| true,
    );
    assert!(after_clear["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());
}

#[test]
fn savings_payload_normalizes_camel_case_session_id() {
    let camel = json!({"sessionId": "grok-camel-9", "cwd": "/repo"});
    assert_eq!(savings_payload(&camel)["session_id"], "grok-camel-9");
    let snake = json!({"session_id": "grok-snake-1", "sessionId": "ignored"});
    assert_eq!(savings_payload(&snake)["session_id"], "grok-snake-1");
}
