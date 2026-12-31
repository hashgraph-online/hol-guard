use std::thread;

use super::*;

#[test]
fn expired_owner_handoff_never_dispatches() {
    let deadline = Instant::now();
    for now in [deadline, deadline + Duration::from_millis(1)] {
        let calls = std::cell::Cell::new(0);
        let result = owner_before_deadline(deadline, || now, || calls.set(calls.get() + 1));
        assert_eq!(result, None);
        assert_eq!(calls.get(), 0);
    }
}

#[test]
fn live_owner_handoff_preserves_the_request_result() {
    let now = Instant::now();
    let deadline = now + Duration::from_millis(1);
    let calls = std::cell::Cell::new(0);
    let result = owner_before_deadline(
        deadline,
        || now,
        || {
            calls.set(calls.get() + 1);
            Err::<(), _>(EVIDENCE_SUBMISSION_UNCERTAIN)
        },
    );
    assert_eq!(result, Some(Err(EVIDENCE_SUBMISSION_UNCERTAIN)));
    assert_eq!(calls.get(), 1);
}

#[test]
fn the_daemon_acknowledges_a_fatal_notice_only_after_native_recovery() {
    let temporary = tempfile::tempdir().unwrap();
    let home = temporary.path().canonicalize().unwrap();
    let home_text = home.to_str().unwrap();
    std::fs::write(home.join("guard.db"), b"not a SQLite database").unwrap();
    let mut writer = Writer::new(home_text, "guard");
    let fatal = || Fatal {
        id: "fatal-fixture".to_owned(),
        code: "native_guard_store_sqlite_corrupt".to_owned(),
        store_key: crate::sqlite_store_probe::evidence_store_key(&home.join("guard.db")).unwrap(),
    };
    writer.recover(fatal(), WRITER_TIMEOUT);
    assert_eq!(finish_recovery(&mut writer), None);

    drop(crate::hook_evidence_store_gate::hold_storage_gate(&home, WRITER_TIMEOUT).unwrap());
    writer.recover(fatal(), WRITER_TIMEOUT);
    assert_eq!(
        finish_recovery(&mut writer).as_deref(),
        Some("fatal-fixture")
    );
}

fn finish_recovery(writer: &mut Writer) -> Option<String> {
    let deadline = Instant::now() + super::super::DISPATCH_TIMEOUT;
    loop {
        let ack = writer.fatal_ack();
        let running = RECOVERIES
            .lock()
            .unwrap()
            .get(&writer.guard_home)
            .is_some_and(|recovery| recovery.result.is_some());
        if !running {
            return ack;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_stalled_recovery_leaves_submissions_free_and_survives_dispatcher_replacement() {
    let temporary = tempfile::tempdir().unwrap();
    let home = temporary.path().to_str().unwrap();
    let mut writer = Writer::new(home, "guard");
    let fatal = || Fatal {
        id: "fatal-fixture".to_owned(),
        code: "native_guard_store_sqlite_corrupt".to_owned(),
        store_key: Some("fixture-store".to_owned()),
    };
    let (release, blocked) = mpsc::channel();
    writer.recover_with(fatal(), WRITER_TIMEOUT, move |_, _, _, _| {
        blocked.recv_timeout(WRITER_TIMEOUT).is_ok()
    });
    let call = crate::daemon_edge::library::call_body(
        "hook.dispatch_evidence",
        &json!({"method": "submit_post_tool_activity", "fields": {
            "harness": "codex", "event": "PostToolUse", "payload": {},
        }}),
    )
    .unwrap();
    assert!(matches!(writer.submit(&call), Outcome::Forward));
    assert!(writer.fatal_ack().is_none());

    drop(writer);
    let mut replacement = Writer::new(home, "guard");
    let mut other_store = fatal();
    other_store.store_key = Some("other-store".to_owned());
    replacement.recover_with(other_store, WRITER_TIMEOUT, |_, _, _, _| {
        panic!("the original recovery is still running")
    });
    release.send(()).unwrap();
    assert_eq!(finish_recovery(&mut replacement), None);
    drop(replacement);

    let mut replacement = Writer::new(home, "guard");
    replacement.recover_with(fatal(), WRITER_TIMEOUT, |_, _, _, _| {
        panic!("the original recovery already completed")
    });
    assert_eq!(replacement.fatal_ack().as_deref(), Some("fatal-fixture"));
    let mut keyless = fatal();
    keyless.store_key = None;
    replacement.recover_with(keyless, WRITER_TIMEOUT, |_, _, _, _| {
        panic!("an unidentified store must not be repaired")
    });
    assert_eq!(replacement.fatal_ack(), None);
    replacement.recover_with(fatal(), WRITER_TIMEOUT, |_, _, _, _| {
        panic!("the scoped recovery remains available")
    });
    assert_eq!(replacement.fatal_ack().as_deref(), Some("fatal-fixture"));
    replacement.acknowledge_recovery();
    assert!(!RECOVERIES.lock().unwrap().contains_key(home));
}

fn writer_action(method: &str, fields: Value) -> Value {
    let request = json!({"method": method, "fields": fields});
    let call = crate::daemon_edge::library::call_body("hook.dispatch_evidence", &request).unwrap();
    serde_json::to_value(action(&call).unwrap()).unwrap()
}

#[test]
fn a_pre_tool_effect_keeps_its_receipt_link_and_projects_activity_fields() {
    let request = writer_action(
        "submit_hook_edge_evidence",
        json!({
            "receipt": {"decision_id": "decision"}, "receipt_recorded": true,
            "activity": {"harness": "codex", "payload": {}, "settled": true,
                "response": {"policy_action": "allow", "unrelated": true}},
            "activity_recorded": false,
        }),
    );
    assert_eq!(request["action"], "submit_hook_edge_evidence");
    assert_eq!(request["receipt"]["decision_id"], "decision");
    assert_eq!(request["receipt_recorded"], true);
    assert_eq!(
        request["activity"]["response"],
        json!({"policy_action": "allow"})
    );
}

#[test]
fn post_tool_evidence_preserves_discovery_ownership() {
    let mut fields = json!({"harness": "codex", "receipt": {}, "payload": {}});
    for (recorded, expected) in [
        (false, "submit_post_tool_activity"),
        (true, "submit_remaining_post_tool_activity"),
    ] {
        fields["discovery_recorded"] = json!(recorded);
        let request = writer_action("submit_post_tool_edge_evidence", fields.clone());
        assert_eq!(request["action"], expected);
        assert_eq!(request["event"], "PostToolUse");
        assert_eq!(request["receipt"], json!({}));
    }
    fields["payload"] = Value::Null;
    assert_eq!(
        writer_action("submit_post_tool_edge_evidence", fields),
        json!({"action": "submit_native_decision_receipt", "receipt": {}})
    );
}

#[test]
fn oversized_post_tool_pairs_split_before_transport_without_repeating_discovery() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join("native-runtime")).unwrap();
    let mut writer = Writer::new(home.path().to_str().unwrap(), "guard");
    let part = "x".repeat(MAX_REQUEST_BYTES / 2);
    let frame = json!({"method":"submit_post_tool_edge_evidence", "fields": {
        "harness":"codex", "payload":{"data":part}, "receipt":{"data":part},
        "discovery_recorded":true,
    }});
    let call = crate::daemon_edge::library::call_body("hook.dispatch_evidence", &frame).unwrap();
    let Outcome::Split([receipt, activity]) = writer.submit(&call) else {
        panic!("expected two unsent submissions");
    };
    for single in [&receipt, &activity] {
        assert!(single.len() < MAX_REQUEST_BYTES);
        assert!(split_post_tool(single).is_none());
    }
    let first = serde_json::to_value(action(&receipt).unwrap()).unwrap();
    assert_eq!(first["action"], "submit_native_decision_receipt");
    assert_eq!(first["receipt"], frame["fields"]["receipt"]);
    assert!(first.get("payload").is_none());
    let second = serde_json::to_value(action(&activity).unwrap()).unwrap();
    assert_eq!(second["action"], "submit_remaining_post_tool_activity");
    assert_eq!(second["payload"], frame["fields"]["payload"]);
    assert!(second.get("receipt").is_none());
}

#[test]
fn only_post_tool_pairs_can_split() {
    let mut frame = json!({"method":"submit_post_tool_edge_evidence", "fields": {
        "harness":"codex", "payload":{}, "receipt":{},
    }});
    let call = |frame: &Value| {
        crate::daemon_edge::library::call_body("hook.dispatch_evidence", frame).unwrap()
    };
    let [_, activity] = split_post_tool(&call(&frame)).unwrap();
    let second = serde_json::to_value(action(&activity).unwrap()).unwrap();
    assert_eq!(second["action"], "submit_post_tool_activity");
    frame["method"] = json!("submit_hook_edge_evidence");
    assert!(split_post_tool(&call(&frame)).is_none());
    frame["method"] = json!("submit_post_tool_edge_evidence");
    frame["fields"]["receipt"] = Value::Null;
    assert!(split_post_tool(&call(&frame)).is_none());
}

#[test]
fn only_a_bound_writer_reply_can_request_store_recovery() {
    let mut result = json!({
        "schema": HOOK_EVIDENCE_WRITER_RESULT_SCHEMA,
        "request_id": "sent", "request_sha256": "digest", "status": "ok", "code": "ok",
        "payload": {"queued": true, "store_fatal": {"id": "fatal", "code": "error"}},
    });
    let reply = serde_json::to_vec(&result).unwrap();
    assert!(matches!(
        reply_outcome(&reply, "sent", "other"),
        Err("invalid_writer_reply")
    ));
    assert!(matches!(
        reply_outcome(&reply, "other", "digest"),
        Err("invalid_writer_reply")
    ));
    assert!(
        matches!(reply_outcome(&reply, "sent", "digest"), Ok(Outcome::Recover(fatal)) if fatal.id == "fatal")
    );
    result["payload"]["store_fatal"]["recovery_owner"] = json!("resident");
    let unkeyed = serde_json::to_vec(&result).unwrap();
    assert!(matches!(
        reply_outcome(&unkeyed, "sent", "digest"),
        Ok(Outcome::Recover(_))
    ));
    result["payload"]["store_fatal"]["store_key"] = json!("store");
    let reply = serde_json::to_vec(&result).unwrap();
    assert!(matches!(
        reply_outcome(&reply, "sent", "digest"),
        Ok(Outcome::Complete)
    ));
}

#[test]
fn only_affirmed_queue_acceptance_releases_linked_activity() {
    for (queued, fatal, accepted) in [
        (true, Value::Null, true),
        (false, Value::Null, false),
        (true, json!({"unexpected": true}), false),
    ] {
        let reply = serde_json::to_vec(&json!({
            "schema": HOOK_EVIDENCE_WRITER_RESULT_SCHEMA,
            "request_id": "sent", "request_sha256": "digest", "status": "ok",
            "code": "ok", "payload": {"queued": queued, "store_fatal": fatal},
        }))
        .unwrap();
        let outcome = reply_outcome(&reply, "sent", "digest").unwrap();
        if accepted {
            assert!(matches!(outcome, Outcome::Accepted));
        } else {
            assert!(matches!(outcome, Outcome::Complete));
        }
    }
}

#[test]
fn a_bound_writer_refusal_logs_only_its_known_code_without_retry() {
    let home = tempfile::tempdir().unwrap();
    let writer = Writer::new(home.path().to_str().unwrap(), "daemon");
    let mut response = json!({
        "schema": HOOK_EVIDENCE_WRITER_RESULT_SCHEMA,
        "request_id": "sent", "request_sha256": "digest", "status": "error",
        "code": "writer_unavailable", "payload": {"message": "sensitive evidence"},
    });
    let reply = serde_json::to_vec(&response).unwrap();
    let code = reply_outcome(&reply, "sent", "digest").err().unwrap();
    assert!(matches!(writer.record_failure(code), Outcome::Complete));
    let line = std::fs::read_to_string(home.path().join("logs/daemon.log")).unwrap();
    let entry = crate::strict_json_value(line.as_bytes()).unwrap();
    assert_eq!(entry["event"], "daemon_evidence_submission_failed");
    assert_eq!(entry["detail"], "writer_unavailable");
    assert!(!line.contains("sensitive evidence"));

    response["code"] = json!("sensitive evidence");
    let reply = serde_json::to_vec(&response).unwrap();
    assert!(matches!(
        reply_outcome(&reply, "sent", "digest"),
        Err("writer_refused")
    ));
}

#[test]
fn a_state_error_before_delivery_leaves_the_compatibility_path_available() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join("native-runtime"), b"not a directory").unwrap();
    let effect = json!({"method": "submit_post_tool_activity", "fields": {
        "harness": "claude-code",
        "event": "PostToolUse",
        "payload": {},
    }});
    let call = crate::daemon_edge::library::call_body("hook.dispatch_evidence", &effect).unwrap();
    let mut writer = Writer::new(home.path().to_str().unwrap(), "guard");
    assert!(matches!(writer.submit(&call), Outcome::Forward));
}

#[test]
fn an_unprovisioned_owner_falls_back_before_startup() {
    let home = tempfile::tempdir().unwrap();
    let state =
        crate::resident_state::ensure_private_directory(&home.path().join("native-runtime"), true)
            .unwrap();
    let effect = json!({"method": "submit_post_tool_activity", "fields": {
        "harness": "claude-code",
        "event": "PostToolUse",
        "payload": {},
    }});
    let call = crate::daemon_edge::library::call_body("hook.dispatch_evidence", &effect).unwrap();
    let mut writer = Writer::new(home.path().to_str().unwrap(), "guard");
    assert!(matches!(writer.submit(&call), Outcome::Forward));
    assert!(
        crate::resident_state::discover_home_states_prefer(&state, None)
            .unwrap()
            .is_empty()
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn the_selected_vault_provisions_cold_evidence_state() {
    use std::os::unix::fs::PermissionsExt;

    use base64ct::{Base64UrlUnpadded, Encoding};

    use crate::encrypted_secret_store::EncryptedFileSecretStore;
    use crate::policy_integrity_resolver::{build_scoped_secret_ref, POLICY_INTEGRITY_KEY_REF};
    use crate::policy_verifier_key_provision::VerifierKeyProvision;

    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    let state_directory = || super::state_directory(&home, Instant::now() + WRITER_TIMEOUT);
    assert!(state_directory().is_none());
    assert!(!home.join("native-runtime").exists());

    let master = [7; 32];
    let key_ref = build_scoped_secret_ref(POLICY_INTEGRITY_KEY_REF, &home);
    let mut vault = EncryptedFileSecretStore::new(&home);
    vault
        .set_secret(&key_ref, &Base64UrlUnpadded::encode_string(&master))
        .unwrap();
    #[cfg(target_os = "linux")]
    vault
        .set_secret(&format!("hol-guard:fallback-preferred:{key_ref}"), "1")
        .unwrap();

    let state = state_directory().unwrap();
    assert_eq!(state, home.join("native-runtime"));
    assert_eq!(
        provision_verifier_key(&state, &master).unwrap(),
        VerifierKeyProvision::Verified
    );

    // A transient publication failure can leave the private directory empty.
    std::fs::remove_file(state.join(VERIFIER_KEY_FILE_NAME)).unwrap();
    assert_eq!(state_directory(), Some(state.clone()));
    assert_eq!(
        provision_verifier_key(&state, &master).unwrap(),
        VerifierKeyProvision::Verified
    );
}

#[test]
fn stalled_state_access_releases_the_submitter_and_keeps_the_home_lease() {
    let home = tempfile::tempdir().unwrap();
    let (started, starting) = mpsc::channel();
    let (resume, blocked) = mpsc::channel();
    let answer = access_state_before(
        home.path(),
        Instant::now() + Duration::from_millis(100),
        &INSPECTING_HOMES,
        move |_| {
            started.send(()).unwrap();
            blocked.recv_timeout(WRITER_TIMEOUT).is_ok()
        },
    );
    assert_eq!(answer, None);
    starting.recv_timeout(WRITER_TIMEOUT).unwrap();
    assert_eq!(
        state_directory(home.path(), Instant::now() + WRITER_TIMEOUT),
        None
    );
    resume.send(()).unwrap();
}

#[test]
fn an_in_flight_provisioner_preserves_access_to_an_existing_owner() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap();
    let _lease = StateAccessLease::acquire(&home, &PROVISIONING_HOMES).unwrap();
    let state_directory = || super::state_directory(&home, Instant::now() + WRITER_TIMEOUT);
    assert!(state_directory().is_none());

    let state = home.join("native-runtime");
    std::fs::create_dir(&state).unwrap();
    assert_eq!(state_directory(), Some(state));
}

#[cfg(unix)]
#[test]
fn state_cannot_redirect_startup_to_another_home() {
    let home = tempfile::tempdir().unwrap();
    let other_home = tempfile::tempdir().unwrap();
    let other_state = other_home.path().join("native-runtime");
    std::fs::create_dir(&other_state).unwrap();
    std::os::unix::fs::symlink(&other_state, home.path().join("native-runtime")).unwrap();
    assert!(state_directory(home.path(), Instant::now() + WRITER_TIMEOUT).is_none());
}

#[test]
fn a_submission_waits_for_an_early_start_to_leave_the_state_directory() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join("native-runtime")).unwrap();
    let starting = STATE_ACCESS.write().unwrap_or_else(PoisonError::into_inner);
    let lease = StateAccessLease::acquire(home.path(), &INSPECTING_HOMES).unwrap();
    std::thread::scope(|scope| {
        let (sender, receiver) = mpsc::channel();
        let path = home.path();
        scope.spawn(move || sender.send(submission_state(path).1));
        let early = receiver.recv_timeout(Duration::from_millis(50));
        drop(lease);
        drop(starting);
        assert!(early.is_err(), "the submission gave up instead of waiting");
        let state = receiver.recv_timeout(Duration::from_secs(30)).unwrap();
        assert!(state.is_some());
    });
}
