use std::path::PathBuf;

use serde_json::{json, Value};

use super::super::seen::{self, Session, Span};
use super::{
    allows_pretool_context, allows_prompt_staging, clear, clear_scope, commit, deliver, prepare,
    savings_payload, stage, staging_response, uses_handoff, StagedContext,
};

fn raw_payload(session_id: Option<&str>, cwd: &str) -> Value {
    let mut raw = json!({"cwd": cwd});
    if let Some(id) = session_id {
        raw["session_id"] = json!(id);
    }
    raw
}

fn allow_reply() -> Value {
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
    let raw = raw_payload(Some("grok-sess-1"), "/repo");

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
    let trimmed = Span::new("src/trimmed.rs", 1, 5, "fn cut() {}");
    // Capture diverts remember/forget to request-local state without mutating `seen`.
    let ((), deferred) = seen::capture_for_delivery(|| {
        seen::remember(&session, &[span.clone(), trimmed.clone()]);
        seen::forget(&session, |item| item == &trimmed);
    });
    assert_eq!(deferred, vec![span.clone()]);
    assert!(seen::earlier(&session).is_empty());

    stage(
        guard_home,
        &raw,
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
    assert!(!allows_pretool_context(&denied, false));
    deliver(
        &mut denied,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
        |_| true,
    );
    assert!(denied["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());
    assert!(seen::earlier(&session).is_empty());

    // The first allowed PreToolUse receives the staged note and marks spans seen.
    let mut allowed_first = allow_reply();
    assert!(allows_pretool_context(&allowed_first, false));
    deliver(
        &mut allowed_first,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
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
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
        |_| true,
    );
    assert!(allowed_second["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());
}

#[test]
fn watch_mode_non_benign_grok_allow_opens_pretool_slot_only_when_delivering() {
    let tmp = tempfile::tempdir().unwrap();
    let guard_home = tmp.path();
    let raw = raw_payload(Some("grok-watch-1"), "/repo");

    let mut watch_reply = json!({
        "decision": "allow",
        "policy_action": "allow",
        "reason_code": "watch"
    });
    // Non-Watch responses without hookSpecificOutput are not eligible.
    assert!(!allows_pretool_context(&watch_reply, false));
    assert!(allows_pretool_context(&watch_reply, true));

    // Without a staged note, the Watch response shape stays untouched.
    deliver(
        &mut watch_reply,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        true,
        |_| true,
    );
    assert!(watch_reply.get("hookSpecificOutput").is_none());

    // With a staged note, Watch opens the nested PreToolUse allow slot while keeping top-level allow.
    stage(
        guard_home,
        &raw,
        "grok",
        Some("/repo"),
        "watch context note".to_owned(),
        18,
        empty_context("/repo"),
    );
    deliver(
        &mut watch_reply,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        true,
        |_| true,
    );
    assert_eq!(watch_reply["decision"], "allow");
    assert_eq!(
        watch_reply["hookSpecificOutput"],
        json!({
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "additionalContext": "watch context note",
        })
    );
}

#[test]
fn revoked_context_discards_note_and_clear_scope_drops_previous_turn() {
    let tmp = tempfile::tempdir().unwrap();
    let guard_home = tmp.path();
    let raw = raw_payload(Some("grok-sess-2"), "/repo");

    // If project context is turned off before PreToolUse, discard the staged note.
    let session = Session {
        root: PathBuf::from("/repo"),
        app: "grok".to_owned(),
        id: "grok-sess-2".to_owned(),
    };
    let span = Span::new("src/secret.rs", 1, 5, "const X: i32 = 1;");
    stage(
        guard_home,
        &raw,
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
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
        |_| false,
    );
    assert!(revoked["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());
    assert!(seen::earlier(&session).is_empty());

    // Once discarded, a later PreToolUse cannot resurrect it even if re-enabled.
    let mut later = allow_reply();
    deliver(
        &mut later,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
        |_| true,
    );
    assert!(later["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());

    // A new turn's clear_scope drops an unconsumed note even when lookup is empty.
    stage(
        guard_home,
        &raw,
        "grok",
        Some("/repo"),
        "stale turn note".to_owned(),
        15,
        empty_context("/repo"),
    );
    clear_scope(guard_home, &raw, "grok", Some("/repo"));
    let mut after_empty_turn = allow_reply();
    deliver(
        &mut after_empty_turn,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
        |_| true,
    );
    assert!(after_empty_turn["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());

    // Session reset clear() also drops pending notes.
    stage(
        guard_home,
        &raw,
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
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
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

#[test]
fn prepare_and_commit_bind_to_staged_note_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let guard_home = tmp.path();
    let raw = raw_payload(Some("grok-gen-1"), "/repo");

    // Stage note A, prepare it, then replace with note B before commit.
    stage(
        guard_home,
        &raw,
        "grok",
        Some("/repo"),
        "note A".to_owned(),
        6,
        empty_context("/repo"),
    );
    let reply = allow_reply();
    let gen_a = prepare(
        &reply,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
        |_| true,
    )
    .expect("note A prepared");

    stage(
        guard_home,
        &raw,
        "grok",
        Some("/repo"),
        "note B".to_owned(),
        6,
        empty_context("/repo"),
    );

    // Committing note A's stale generation leaves note B untouched.
    let mut stale_commit = allow_reply();
    commit(
        &mut stale_commit,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
        gen_a,
    );
    assert!(stale_commit["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());

    // Note B is still staged and delivers normally.
    let mut fresh = allow_reply();
    let gen_b = prepare(
        &fresh,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
        |_| true,
    )
    .expect("note B still staged");
    commit(
        &mut fresh,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
        gen_b,
    );
    assert_eq!(fresh["hookSpecificOutput"]["additionalContext"], "note B");

    // A failed prepare on note C never deletes a concurrent replacement note D.
    stage(
        guard_home,
        &raw,
        "grok",
        Some("/repo"),
        "note C".to_owned(),
        6,
        empty_context("/repo"),
    );
    let revoked = prepare(
        &reply,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
        |_| {
            stage(
                guard_home,
                &raw,
                "grok",
                Some("/repo"),
                "note D".to_owned(),
                6,
                empty_context("/repo"),
            );
            false
        },
    );
    assert!(revoked.is_none());
    let mut after = allow_reply();
    deliver(
        &mut after,
        &raw,
        "grok",
        guard_home,
        Some("/repo"),
        false,
        |_| true,
    );
    assert_eq!(after["hookSpecificOutput"]["additionalContext"], "note D");
}

#[test]
fn grok_seen_history_and_pending_notes_share_session_identity() {
    let root = std::path::Path::new("example-project");
    for (raw, expected) in [
        (
            json!({"conversation_id": " conversation-example "}),
            "conversation-example",
        ),
        (
            json!({"session_id": "snake", "sessionId": "camel", "conversation_id": "conversation"}),
            "snake",
        ),
        (
            json!({"session_id": " ", "sessionId": "camel", "conversation_id": "conversation"}),
            "camel",
        ),
    ] {
        let session = super::session_for_prompt(&raw, root, "grok").unwrap();
        assert_eq!(session.id, expected);
        assert_eq!(
            super::scope_key(&raw, None),
            Some(format!("session:{expected}"))
        );
    }
    assert!(super::session_for_prompt(
        &json!({"conversation_id": "conversation-example"}),
        root,
        "claude-code"
    )
    .is_none());
}
