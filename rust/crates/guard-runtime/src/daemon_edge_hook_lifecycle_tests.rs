use serde_json::{json, Map, Value};

use super::{
    claude_op, fallback, passthrough_permission_response, question, request, settled, Settled,
    PERMISSION_REQUEST, TURN_STOP,
};

fn object(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

#[test]
fn a_keyless_permission_reply_requires_an_uncontested_absence_of_notices() {
    use crate::hook_authority_state_op::claude_permission_without_notice;

    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("guard.db");
    let no_notice = |session| claude_permission_without_notice(&path, session);
    assert!(no_notice(None));
    assert!(!no_notice(Some("session")));

    let writer = rusqlite::Connection::open(&path).unwrap();
    writer
        .execute_batch("create table sync_state (state_key text primary key);")
        .unwrap();
    assert!(no_notice(Some("session")));

    writer
        .execute_batch(
            "BEGIN IMMEDIATE;
             insert into sync_state values ('claude_permission_notice:session:tool');",
        )
        .unwrap();
    assert!(!no_notice(Some("session")));
    writer.execute_batch("COMMIT").unwrap();
    assert!(!no_notice(Some("session")));
    assert!(no_notice(Some("another")));
}

#[cfg(unix)]
#[test]
fn a_permission_request_without_a_notice_does_not_start_the_library_worker() {
    use crate::daemon_edge::reads::{NativeReads, ReadConfig, HANDSHAKE_SCHEMA};

    let home = tempfile::tempdir().unwrap();
    let store = home.path().join("guard.db");
    rusqlite::Connection::open(&store)
        .unwrap()
        .execute_batch("create table sync_state (state_key text primary key);")
        .unwrap();
    let marker = home.path().join("worker-started");
    let config = ReadConfig::from_line(
        &serde_json::to_vec(&json!({
            "schema": HANDSHAKE_SCHEMA,
            "auth_token": "lifecycle-test",
            "guard_home": home.path(),
            "store_path": store,
            "source": "default",
            "busy_timeout_ms": 1000,
            "cli_command": ["/bin/sh", "-c", "touch \"$1\"", "sh", marker],
        }))
        .unwrap(),
    )
    .unwrap();
    let reads = NativeReads::new(None);
    let hook = super::Hook {
        config: &config,
        reads: &reads,
        port: 4781,
        daemon_pid: 0,
        path: "/v1/hooks/claude-code",
        query: "",
        harness: "claude-code",
    };
    let expires = super::super::hook_scheduler::shared().now() + 5.0;
    assert_eq!(
        hook.lifecycle(
            "claude-code",
            "PermissionRequest",
            &object(json!({"session_id": "session", "tool_name": "Bash"})),
            expires,
        ),
        fallback(PERMISSION_REQUEST)
    );
    assert!(!marker.exists());
}

#[test]
fn the_daemon_retains_the_permission_event_label_without_deciding_it() {
    for (harness, event) in [
        ("copilot", "copilotPermissionRequest"),
        ("muse", "PermissionRequest"),
    ] {
        assert_eq!(
            passthrough_permission_response(harness, event),
            Some(json!({"hookSpecificOutput": {"hookEventName": event}}))
        );
    }
    for (harness, event) in [
        ("claude-code", "PermissionRequest"),
        ("copilot", "PreToolUse"),
        ("codex", "copilotPermissionRequest"),
    ] {
        assert_eq!(passthrough_permission_response(harness, event), None);
    }
}

#[test]
fn only_a_permission_prompt_notification_runs_the_prompt_op() {
    let prompt = object(json!({"notification_type": "permission_prompt"}));
    let idle = object(json!({"notification_type": "idle_prompt"}));
    assert_eq!(
        claude_op("Notification", &prompt),
        Some("claude_permission_prompt")
    );
    assert_eq!(claude_op("Notification", &idle), None);
    assert_eq!(
        claude_op("PermissionRequest", &idle),
        Some(PERMISSION_REQUEST)
    );
    assert_eq!(claude_op("Stop", &idle), Some(TURN_STOP));
    assert_eq!(claude_op("PreToolUse", &prompt), None);
}

#[test]
fn an_unanswered_op_falls_back_as_the_python_worker_did() {
    assert_eq!(fallback(TURN_STOP), None);
    assert_eq!(
        fallback(PERMISSION_REQUEST),
        Some(json!({
            "guard_permission_passthrough": true,
            "hookSpecificOutput": {"hookEventName": "PermissionRequest"},
        }))
    );
    let notice = fallback("claude_permission_prompt").unwrap();
    assert_eq!(
        notice["hookSpecificOutput"]["hookEventName"],
        "Notification"
    );
    assert_eq!(
        notice["systemMessage"],
        notice["hookSpecificOutput"]["additionalContext"]
    );
    assert_eq!(
        notice["systemMessage"],
        "HOL Guard is holding this Claude request for review. The HOL Guard runtime could not render the full notice, so nothing in this prompt should be read as HOL Guard allowing the action."
    );
}

#[test]
fn the_request_carries_the_key_the_session_and_only_lifecycle_fields() {
    let payload = object(json!({
        "session_id": "  s-1 ",
        "tool_name": "Bash",
        "message": "m",
        "tool_input": {"command": "ls"},
    }));
    let key = object(json!({"integrity_key_b64": "a2V5", "integrity_key_id": "k1"}));
    let built = request(
        "/g/guard.db",
        "/g",
        TURN_STOP,
        "2026-11-11T00:00:00+00:00",
        Some(&key),
        &payload,
    )
    .unwrap();
    assert_eq!(built.schema, "guard-hook-authority-state-request.v1");
    assert!(built.request_id.starts_with("hook-authority-state-"));
    assert_eq!(built.op, TURN_STOP);
    assert_eq!(built.integrity_key_b64.as_deref(), Some("a2V5"));
    assert_eq!(built.integrity_key_id.as_deref(), Some("k1"));
    assert_eq!(built.session_id.as_deref(), Some("s-1"));
    assert_eq!(
        built.payload,
        Some(json!({"session_id": "  s-1 ", "tool_name": "Bash", "message": "m"}))
    );
}

#[test]
fn a_blank_session_and_a_missing_key_are_left_out() {
    let payload = object(json!({"session_id": "   "}));
    let built = request("/g/guard.db", "/g", TURN_STOP, "now", None, &payload).unwrap();
    assert_eq!(built.session_id, None);
    assert_eq!(built.integrity_key_b64, None);
}

#[test]
fn only_an_ask_user_question_call_is_the_question() {
    let bash = object(json!({"tool_name": "Bash", "tool_input": {}}));
    assert_eq!(question(&bash), None);
    let asked = object(json!({
        "tool_name": " AskUserQuestion ",
        "tool_input": {"questions": []},
        "tool_response": {"answers": {"Allow?": "Allow once"}, "note": "n"},
    }));
    let built = question(&asked).unwrap();
    assert_eq!(built["event"], json!("PostToolUse"));
    assert_eq!(built["tool_name"], json!(" AskUserQuestion "));
    assert_eq!(built["tool_response"], json!({"note": "n"}));
    assert_eq!(built["response_answers"], json!([["Allow?", "Allow once"]]));
}

#[test]
fn a_response_without_an_answers_map_has_no_pairs() {
    let asked = object(json!({"tool_name": "askuserquestion", "tool_response": "done"}));
    let built = question(&asked).unwrap();
    assert_eq!(built["tool_response"], json!("done"));
    assert_eq!(built["tool_input"], Value::Null);
    assert_eq!(built["response_answers"], Value::Null);
}

#[test]
fn answers_to_several_questions_are_left_to_the_review() {
    let asked = object(json!({
        "tool_name": "AskUserQuestion",
        "tool_response": {"answers": {"a": "1", "b": "2"}},
    }));
    assert_eq!(question(&asked), None);
}

#[test]
fn the_reply_is_read_as_the_python_settlement_read_it() {
    assert_eq!(settled(&json!({"outcome": "none"})), None);
    assert_eq!(
        settled(&json!({"outcome": "unseen"})),
        Some(Settled::Answered)
    );
    assert_eq!(
        settled(&json!({"outcome": "unanswered"})),
        Some(Settled::Answered)
    );
    assert_eq!(settled(&json!({"outcome": "unseen", "extra": 1})), None);
    assert_eq!(settled(&json!({"outcome": 1})), None);
    let save = json!({
        "outcome": "save",
        "artifact_id": "a",
        "pending_artifact_hash": "h",
        "reason": "r",
        "source": "s",
        "plan": {},
    });
    let Some(Settled::Save(fields)) = settled(&save) else {
        panic!("save expected");
    };
    assert_eq!(
        Value::Object(fields),
        json!({"artifact_id": "a", "pending_artifact_hash": "h", "reason": "r", "source": "s", "plan": {}})
    );
    let mut empty = save.clone();
    empty["reason"] = json!("");
    assert_eq!(settled(&empty), None);
    let mut extra = save;
    extra["more"] = json!(true);
    assert_eq!(settled(&extra), None);
}
