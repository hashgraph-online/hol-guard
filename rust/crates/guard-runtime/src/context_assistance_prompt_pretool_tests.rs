use guard_contracts::GuardHookEnvelopeV2;
use serde_json::json;

use super::{
    allows_pretool_context, allows_prompt_staging, clear, deliver, stage, staging_response,
    uses_handoff,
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

    stage(
        guard_home,
        &prompt_env,
        "grok",
        Some("/repo"),
        "HOL Guard CIGAR mapped this request".to_owned(),
        35,
        vec!["src/lib.rs".to_owned()],
    );

    // A denied PreToolUse must neither receive nor consume the staged note.
    let mut denied = json!({
        "decision": "deny",
        "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny"}
    });
    assert!(!allows_pretool_context(&denied));
    deliver(&mut denied, &prompt_env, "grok", guard_home, Some("/repo"));
    assert!(denied["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());

    // The first allowed PreToolUse receives the staged note.
    let mut allowed_first = json!({
        "decision": "allow",
        "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}
    });
    assert!(allows_pretool_context(&allowed_first));
    deliver(
        &mut allowed_first,
        &prompt_env,
        "grok",
        guard_home,
        Some("/repo"),
    );
    assert_eq!(
        allowed_first["hookSpecificOutput"]["additionalContext"],
        "HOL Guard CIGAR mapped this request"
    );

    // Subsequent tool calls in the same turn do not repeat the note.
    let mut allowed_second = json!({
        "decision": "allow",
        "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}
    });
    deliver(
        &mut allowed_second,
        &prompt_env,
        "grok",
        guard_home,
        Some("/repo"),
    );
    assert!(allowed_second["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());
}

#[test]
fn newer_prompt_replaces_unconsumed_note_and_clear_drops_it() {
    let tmp = tempfile::tempdir().unwrap();
    let guard_home = tmp.path();
    let env = envelope(Some("grok-sess-2"), "/repo");

    stage(
        guard_home,
        &env,
        "grok",
        Some("/repo"),
        "first note".to_owned(),
        10,
        vec![],
    );
    stage(
        guard_home,
        &env,
        "grok",
        Some("/repo"),
        "second note".to_owned(),
        11,
        vec![],
    );
    let mut reply = json!({
        "decision": "allow",
        "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}
    });
    deliver(&mut reply, &env, "grok", guard_home, Some("/repo"));
    assert_eq!(
        reply["hookSpecificOutput"]["additionalContext"],
        "second note"
    );

    stage(
        guard_home,
        &env,
        "grok",
        Some("/repo"),
        "before reset".to_owned(),
        12,
        vec![],
    );
    clear("grok", "grok-sess-2");
    let mut after_clear = json!({
        "decision": "allow",
        "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}
    });
    deliver(&mut after_clear, &env, "grok", guard_home, Some("/repo"));
    assert!(after_clear["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());
}
