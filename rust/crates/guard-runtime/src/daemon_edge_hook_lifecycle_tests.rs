use serde_json::{json, Map, Value};

use super::{
    claude_op, fallback, passthrough_permission_response, question, request, settled, Settled,
    PERMISSION_PROMPT, PERMISSION_REQUEST, TURN_STOP,
};

fn object(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

#[test]
fn keyless_lifecycle_requires_an_uncontested_absence_of_session_state() {
    use crate::hook_authority_state_op::evaluate_local_claude_lifecycle;

    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("guard.db");
    let run = |op, session_id| {
        let payload = object(json!({
            "session_id": session_id,
            "tool_name": "Bash",
            "notification_type": "permission_prompt",
        }));
        let request = request(
            path.to_str().unwrap(),
            home.path().to_str().unwrap(),
            op,
            "2026-12-11T19:00:00+00:00",
            None,
            &payload,
        )
        .unwrap();
        evaluate_local_claude_lifecycle(&request, None, std::time::Duration::ZERO)
    };
    assert!(run(PERMISSION_REQUEST, "session").is_none());

    let writer = rusqlite::Connection::open(&path).unwrap();
    writer.execute_batch(LIFECYCLE_STORE_SCHEMA).unwrap();
    assert!(run(PERMISSION_REQUEST, "session").is_some());

    writer
        .execute_batch(
            "BEGIN IMMEDIATE;
             insert into sync_state (state_key) values ('claude_permission_notice:session:tool');
             insert into sync_state (state_key) values ('claude_pending_permissions:session');",
        )
        .unwrap();
    for op in [PERMISSION_REQUEST, PERMISSION_PROMPT, TURN_STOP] {
        assert!(run(op, "another").is_none());
    }
    writer.execute_batch("COMMIT").unwrap();
    for op in [PERMISSION_REQUEST, PERMISSION_PROMPT, TURN_STOP] {
        assert!(run(op, "session").is_none());
        assert!(run(op, "another").is_some());
    }
}

const LIFECYCLE_STORE_SCHEMA: &str = "
    create table sync_state (state_key text primary key, payload_json text, updated_at text);
    create table guard_events (event_name text, payload_json text, occurred_at text);";

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn local_claude_lifecycle_does_not_start_the_library_worker() {
    use std::time::Duration;

    use base64ct::{Base64UrlUnpadded, Encoding};

    use crate::daemon_edge::reads::{NativeReads, ReadConfig, HANDSHAKE_SCHEMA};
    use crate::encrypted_secret_store::EncryptedFileSecretStore;
    use crate::hook_authority_state_op::{evaluate, evaluate_local_claude_lifecycle};
    use crate::policy_integrity_resolver::{
        build_scoped_secret_ref, existing_vault_material, PolicyIntegrityMaterial,
        POLICY_INTEGRITY_KEY_REF,
    };

    let home = tempfile::tempdir().unwrap();
    let store = home.path().join("guard.db");
    let connection = rusqlite::Connection::open(&store).unwrap();
    connection.execute_batch(LIFECYCLE_STORE_SCHEMA).unwrap();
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
    let payload = object(json!({
        "session_id": "session",
        "tool_name": "Bash",
        "notification_type": "permission_prompt",
    }));
    assert_eq!(
        hook.lifecycle("claude-code", "PermissionRequest", &payload, expires),
        fallback(PERMISSION_REQUEST)
    );
    for event in ["Notification", "Stop"] {
        assert!(hook
            .lifecycle("claude-code", event, &payload, expires)
            .is_some_and(|reply| reply.is_object()));
    }

    let resolved_home = home.path().canonicalize().unwrap();
    assert!(existing_vault_material(&resolved_home).is_none());
    assert!(!resolved_home.join("secrets").exists());
    let key_ref = build_scoped_secret_ref(POLICY_INTEGRITY_KEY_REF, &resolved_home);
    let mut vault = EncryptedFileSecretStore::new(&resolved_home);
    let key_b64 = Base64UrlUnpadded::encode_string(&[7; 32]);
    vault.set_secret(&key_ref, &key_b64).unwrap();
    #[cfg(target_os = "linux")]
    {
        assert!(existing_vault_material(&resolved_home).is_none());
        vault
            .set_secret(&format!("hol-guard:fallback-preferred:{key_ref}"), "1")
            .unwrap();
    }
    let material = existing_vault_material(&resolved_home).unwrap();
    let key = object(json!({
        "integrity_key_b64": key_b64,
        "integrity_key_id": material.key_id,
    }));
    let now = super::now_isoformat().unwrap();
    let build_request = |op, key| {
        request(
            store.to_str().unwrap(),
            resolved_home.to_str().unwrap(),
            op,
            &now,
            key,
            &payload,
        )
        .unwrap()
    };
    let mut notice = build_request("claude_record_notice", Some(&key));
    notice.tool_name = Some("Bash".to_owned());
    notice.payload = Some(json!({
        "session_id": "session",
        "tool_name": "Bash",
        "artifact_id": "artifact",
        "artifact_hash": "hash",
        "command": "printf hello",
        "reason": "Approval required",
        "saved_at": now,
    }));
    evaluate(&notice).unwrap();

    let foreign_key = PolicyIntegrityMaterial {
        raw_key: vec![8; 32],
        key_id: "foreign-key".to_owned(),
    };
    assert!(evaluate_local_claude_lifecycle(
        &build_request(PERMISSION_PROMPT, None),
        Some(foreign_key),
        Duration::ZERO,
    )
    .is_none());

    let expires = super::super::hook_scheduler::shared().now() + 5.0;
    let signed = hook
        .lifecycle("claude-code", "PermissionRequest", &payload, expires)
        .unwrap();
    assert!(signed["systemMessage"].is_string());

    let post_tool = object(json!({
        "session_id": "session",
        "tool_name": "AskUserQuestion",
        "tool_input": {"questions": []},
    }));
    assert!(hook
        .lifecycle("claude-code", "PostToolUse", &post_tool, expires)
        .is_none());
    let save = object(json!({
        "session_id": "session",
        "artifact_id": "artifact",
        "pending_artifact_hash": "hash",
    }));
    let consumed = hook
        .authority_op(super::QUESTION_CONSUME, &save, expires, |request| {
            request.payload = Some(Value::Object(save.clone()));
        })
        .unwrap();
    assert_eq!(consumed, json!({"consumed": true}));
    let pending: i64 = connection
        .query_row(
            "select count(*) from sync_state where state_key like 'claude_pending_permission:%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(pending, 0);

    let mut events = connection
        .prepare("select event_name from guard_events order by rowid")
        .unwrap();
    let names = events
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(names, ["claude/permission_prompt", "claude/turn_stop"]);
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
