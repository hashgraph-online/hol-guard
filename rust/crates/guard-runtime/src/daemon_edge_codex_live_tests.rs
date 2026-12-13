use std::sync::{mpsc, Arc, Mutex};

use super::super::super::super::CodexOutboxWake;
use super::prepared::admission_retry_args;
use super::*;

#[test]
fn admission_retry_preserves_the_reviewed_call_and_its_relay_context() {
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_use_id": "call-1",
        "tool_input": { "command": "pwd" },
    });
    let mut continuation = json!({
        "payload": { "hook_input": payload.to_string() },
        "original": { "home_dir": "/home" },
        "projected_review": { "workspace": "/project" },
    });
    let args = admission_retry_args(&continuation, "2026-01-01T00:00:00Z").unwrap();
    assert_eq!(
        args["payload"],
        json!({"tool_name": "Bash", "tool_use_id": "call-1"})
    );
    assert_eq!(
        args["relay_call"],
        json!({"payload": payload, "workspace": "/project", "home_dir": "/home"})
    );
    continuation["payload"]["hook_input"] = json!(r#"{"tool_name":"Read","tool_name":"Bash"}"#);
    assert!(admission_retry_args(&continuation, "2026-01-01T00:00:00Z").is_none());
}

#[test]
fn review_only_replaces_raw_input_with_a_bounded_projection_before_dispatch() {
    let continuation = json!({
        "payload": {"hook_input": "{}"},
        "prepared": {"authority_resolved": true, "request": {"id": "waiting"}, "previous": null},
    });
    let projected = json!(["m", []]);
    assert_eq!(
        review_only_request(&continuation, Some(projected.clone())),
        json!({"payload": {
            "projected_hook_payload": projected,
            "event_name": "PreToolUse",
            "worker_route": "hook_review",
            "review_budget_ms": 1450,
            "workspace_policy_observed": false,
            "store_permissions_repaired": false,
        }, "prepared": {"authority_resolved": true}, "review_only": true})
    );
    assert_eq!(
        review_only_request(
            &continuation,
            Some(json!(["m", ["x".repeat(CODEX_LIVE_FORWARD_LIMIT)]]))
        ),
        json!({"payload": {"hook_input": "{}"}, "prepared": {"authority_resolved": true}, "review_only": true})
    );
}

#[cfg(unix)]
#[test]
fn projected_review_repairs_the_guard_home_and_sqlite_files() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("guard");
    std::fs::create_dir(&home).unwrap();
    let journal = home.join("guard.db-journal");
    std::fs::write(&journal, b"").unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(repair_prepared_store_permissions(&home));
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&home), 0o700);
    assert_eq!(mode(&journal), 0o600);
    let alias = root.path().join("alias");
    symlink(&home, &alias).unwrap();
    assert!(!repair_prepared_store_permissions(&alias));
}

#[test]
fn live_context_accounts_for_ascii_json_expansion() {
    let host = HookAdapterHostV1 {
        tilde_home: Some("/home/user".into()),
        default_home: Some("/home/user".into()),
        cwd: Some("/workspace".into()),
    };
    assert!(live_context_within_store_limit(
        &"a".repeat(MAX_STORE_INPUT_BYTES),
        "/home/user",
        Some("/bin"),
        &host,
    ));
    assert!(!live_context_within_store_limit(
        &"\u{0000}".repeat(MAX_STORE_INPUT_BYTES),
        "/home/user",
        Some("/bin"),
        &host,
    ));
}

#[test]
fn live_projection_borrows_only_the_review_bound_to_the_waiting_request() {
    let prepared = json!({
        "authority_resolved": true,
        "precheck": {"workspace": "/workspace", "facts": {
            "request_id": "request-1", "authority_resolved": true
        }},
        "original_input": {
            "hook_payload": ["m", []],
            "precheck": {
                "review_required": true,
                "claimed_saved_allow_hash": "stored-hash",
                "claimed_approval_request_id": "request-1"
            }
        }
    });
    assert_eq!(
        codex_live_projected_review(&prepared, "request-1"),
        Some(json!({
            "workspace": "/workspace",
            "claimed_saved_allow_hash": "stored-hash",
            "claimed_approval_request_id": "request-1"
        }))
    );
    assert_eq!(
        codex_live_projected_review(&prepared, "request-2"),
        Some(Value::Null)
    );
    let mut mismatched_claim = prepared;
    mismatched_claim["original_input"]["precheck"]["claimed_approval_request_id"] =
        json!("request-2");
    assert_eq!(
        codex_live_projected_review(&mismatched_claim, "request-1"),
        Some(Value::Null)
    );
    assert_eq!(codex_live_projected_review(&Value::Null, "request-1"), None);
}

#[test]
fn a_codex_block_falls_back_when_the_store_gate_is_unavailable() {
    let home = tempfile::tempdir().unwrap();
    let gate = std::fs::File::create(
        home.path()
            .join(crate::hook_evidence_store_gate::STORAGE_GATE_FILE_NAME),
    )
    .unwrap();
    fs2::FileExt::lock_exclusive(&gate).unwrap();
    let handshake = json!({
        "schema": "guard-daemon-edge-handshake.v1",
        "auth_token": "fixture-token",
        "guard_home": home.path(),
        "store_path": home.path().join("guard.db"),
        "source": "fixture-source",
        "busy_timeout_ms": 10,
    });
    let config = ReadConfig::from_line(handshake.to_string().as_bytes()).unwrap();
    let args = Map::from_iter([("request_id".to_owned(), json!("blocked-fixture"))]);
    assert_eq!(
        codex_live_without_review(&args, &config, &NativeReads::new(None)),
        None
    );
}

#[test]
fn a_queued_outbox_wake_keeps_the_latest_generation() {
    let home = tempfile::tempdir().unwrap();
    let handshake = json!({
        "schema": "guard-daemon-edge-handshake.v1",
        "auth_token": "fixture-token",
        "guard_home": home.path(),
        "store_path": home.path().join("guard.db"),
        "source": "fixture-source",
        "busy_timeout_ms": 10,
    });
    let reads = NativeReads::new(None);
    reads.accept_handshake(handshake.to_string().as_bytes());
    let config = reads.config().unwrap();
    let (signal, queued) = mpsc::sync_channel(1);
    let pending = Arc::new(Mutex::new(None));
    assert!(reads
        .codex_live_outbox_wake
        .set(Some(CodexOutboxWake {
            pending: Arc::clone(&pending),
            signal,
        }))
        .is_ok());

    assert!(queue_outbox_wake(&reads, &config, 3));
    assert!(queue_outbox_wake(&reads, &config, 4));
    assert!(queue_outbox_wake(&reads, &config, 2));

    assert_eq!(queued.try_recv(), Ok(()));
    assert_eq!(queued.try_recv(), Err(mpsc::TryRecvError::Empty));
    let (_, generation) = pending.lock().unwrap().take().unwrap();
    assert_eq!(generation, 4);
    drop(queued);
    assert!(!queue_outbox_wake(&reads, &config, 5));
}
