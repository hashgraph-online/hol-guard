use guard_contracts::{GuardStoreRequestV1, GUARD_STORE_REQUEST_SCHEMA};
use rusqlite::Connection;
use serde_json::{json, Map, Value};

use super::{call_key, LOOKUP_METHOD, RECORD_METHOD, REVIEW_METHOD};
use crate::guard_store_cmd_vectors_tests::temp_home;
use crate::guard_store_op::evaluate_guard_store_request;

fn payload(call_id: &str, command: &str) -> Map<String, Value> {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_call_id": call_id,
        "tool_name": "bash",
        "tool_input": {"command": command},
    })
    .as_object()
    .unwrap()
    .clone()
}

fn seeded_home(tag: &str) -> std::path::PathBuf {
    let home = temp_home(tag);
    Connection::open(home.join("guard.db"))
        .unwrap()
        .execute_batch(
            "create table guard_review_outbox_events (
                stream_sequence integer primary key,
                payload_hash text not null default ''
            );
            create table guard_continuation_effects (
                effect_key text primary key,
                request_id text not null,
                evidence_id text not null,
                event_name text not null,
                created_at text not null
            )",
        )
        .unwrap();
    home
}

fn call(home: &std::path::Path, method: &str, payload: &Map<String, Value>, now: &str) -> Value {
    call_as(home, "omp", method, payload, now, None)
}

fn call_as(
    home: &std::path::Path,
    harness: &str,
    method: &str,
    payload: &Map<String, Value>,
    now: &str,
    approval_reuse_status: Option<Value>,
) -> Value {
    let mut args = Map::new();
    args.insert("harness".to_owned(), json!(harness));
    args.insert("payload".to_owned(), Value::Object(payload.clone()));
    args.insert("now".to_owned(), json!(now));
    if let Some(status) = approval_reuse_status {
        args.insert("approval_reuse_status".to_owned(), status);
    }
    call_with(home, method, args)
}

fn call_with(home: &std::path::Path, method: &str, args: Map<String, Value>) -> Value {
    let request = GuardStoreRequestV1 {
        schema: GUARD_STORE_REQUEST_SCHEMA.to_owned(),
        request_id: "admitted-call".to_owned(),
        store_path: home.join("guard.db").to_string_lossy().into_owned(),
        guard_home: home.to_string_lossy().into_owned(),
        method: method.to_owned(),
        source: "default".to_owned(),
        busy_timeout_ms: 5000,
        args,
    };
    let reply: Value =
        serde_json::from_slice(&evaluate_guard_store_request(&request).unwrap()).unwrap();
    assert_eq!(reply["status"], "ok", "{reply}");
    reply["payload"].clone()
}

const AT: &str = "2026-01-01T00:00:00+00:00";

#[test]
fn key_needs_a_proven_call_id_and_tool_name() {
    let base = payload("call-1", "ls -la");
    assert!(call_key("omp", &base).is_some());
    assert_eq!(call_key("OMP", &base), call_key("omp", &base));
    assert!(call_key("cursor", &base).is_none());
    assert!(call_key("claude-code", &base).is_none());
    let mut blank = base.clone();
    blank.insert("tool_call_id".to_owned(), json!("  "));
    assert!(call_key("omp", &blank).is_none());
    let mut long = base.clone();
    long.insert("tool_call_id".to_owned(), json!("x".repeat(513)));
    assert!(call_key("omp", &long).is_none());
    let mut nameless = base.clone();
    nameless.remove("tool_name");
    assert!(call_key("omp", &nameless).is_none());
    assert_ne!(call_key("omp", &base), call_key("pi", &base));
    let mut other_tool = base.clone();
    other_tool.insert("tool_name".to_owned(), json!("read"));
    assert_ne!(call_key("omp", &base), call_key("omp", &other_tool));
    // The host may present the executed input differently afterwards.
    assert_eq!(
        call_key("omp", &base),
        call_key("omp", &payload("call-1", "ls -la ."))
    );
}

/// The call shape Codex CLI 0.169.0 sends on both hook events.
fn codex_payload(event: &str, call_id: &str) -> Map<String, Value> {
    json!({
        "hook_event_name": event,
        "session_id": "session-1",
        "cwd": "/workspace",
        "tool_use_id": call_id,
        "tool_name": "Bash",
        "tool_input": {"command": "ls -la"},
    })
    .as_object()
    .unwrap()
    .clone()
}

#[test]
fn codex_call_id_is_tool_use_id() {
    let pre = codex_payload("PreToolUse", "exec-1");
    assert!(call_key("codex", &pre).is_some());
    assert_eq!(
        call_key("codex", &pre),
        call_key("codex", &codex_payload("PostToolUse", "exec-1"))
    );
    assert_ne!(
        call_key("codex", &pre),
        call_key("codex", &codex_payload("PostToolUse", "exec-2"))
    );
    // Codex sends no `tool_call_id`; that field alone proves nothing.
    assert!(call_key("codex", &payload("exec-1", "ls -la")).is_none());
}

#[test]
fn codex_post_tool_use_finds_the_admitted_call() {
    let home = seeded_home("admitted-call-codex");
    let pre = codex_payload("PreToolUse", "exec-1");
    assert_eq!(
        call_as(&home, "codex", RECORD_METHOD, &pre, AT, None),
        json!(true)
    );
    let post = codex_payload("PostToolUse", "exec-1");
    assert_eq!(
        call_as(&home, "codex", LOOKUP_METHOD, &post, AT, None),
        json!(true)
    );
    let other = codex_payload("PostToolUse", "exec-2");
    assert_eq!(
        call_as(&home, "codex", LOOKUP_METHOD, &other, AT, None),
        json!(false)
    );
}

#[test]
fn post_tool_use_finds_only_the_admitted_call() {
    let home = seeded_home("admitted-call-match");
    let admitted = payload("call-1", "ls -la");
    assert_eq!(call(&home, LOOKUP_METHOD, &admitted, AT), json!(false));
    assert_eq!(call(&home, RECORD_METHOD, &admitted, AT), json!(true));
    assert_eq!(call(&home, RECORD_METHOD, &admitted, AT), json!(false));

    let mut post = admitted.clone();
    post.insert("hook_event_name".to_owned(), json!("PostToolUse"));
    post.insert("tool_response".to_owned(), json!({"output": "total 0"}));
    assert_eq!(call(&home, LOOKUP_METHOD, &post, AT), json!(true));
    assert_eq!(
        call(&home, LOOKUP_METHOD, &payload("call-2", "ls -la"), AT),
        json!(false)
    );
    let mut other_tool = admitted.clone();
    other_tool.insert("tool_name".to_owned(), json!("write"));
    assert_eq!(call(&home, LOOKUP_METHOD, &other_tool, AT), json!(false));
}

#[test]
fn only_an_explicitly_accepted_review_writes_a_witness() {
    let home = seeded_home("admitted-call-status");
    let admitted = payload("call-1", "ls -la");
    assert_eq!(call(&home, REVIEW_METHOD, &admitted, AT), json!(false));
    for method in [REVIEW_METHOD, RECORD_METHOD] {
        for status in [
            json!("blocked"),
            json!("pending"),
            json!("rejected"),
            json!("not-applicable"),
            json!("Accepted"),
            Value::Null,
            json!(true),
            json!({"status": "accepted"}),
        ] {
            assert_eq!(
                call_as(&home, "omp", method, &admitted, AT, Some(status.clone())),
                json!(false),
                "{method} with {status}"
            );
        }
    }
    assert_eq!(call(&home, LOOKUP_METHOD, &admitted, AT), json!(false));
    assert_eq!(
        call_as(
            &home,
            "omp",
            REVIEW_METHOD,
            &admitted,
            AT,
            Some(json!("accepted"))
        ),
        json!(true)
    );
    assert_eq!(
        call_as(
            &home,
            "omp",
            REVIEW_METHOD,
            &admitted,
            AT,
            Some(json!("accepted"))
        ),
        json!(false)
    );
    assert_eq!(call(&home, LOOKUP_METHOD, &admitted, AT), json!(true));
}

#[test]
fn witness_lasts_one_hour() {
    let home = seeded_home("admitted-call-window");
    let admitted = payload("call-1", "ls -la");
    assert_eq!(call(&home, RECORD_METHOD, &admitted, AT), json!(true));
    assert_eq!(
        call(&home, LOOKUP_METHOD, &admitted, "2026-01-01T01:00:00+00:00"),
        json!(true)
    );
    assert_eq!(
        call(&home, LOOKUP_METHOD, &admitted, "2026-01-01T01:00:01+00:00"),
        json!(false)
    );
    assert_eq!(
        call(&home, LOOKUP_METHOD, &admitted, "2025-12-31T23:59:59+00:00"),
        json!(false)
    );
}

#[test]
fn recording_a_witness_prunes_expired_ones() {
    let home = seeded_home("admitted-call-prune");
    let old = payload("call-1", "ls -la");
    let fresh = payload("call-2", "ls -1");
    assert_eq!(call(&home, RECORD_METHOD, &old, AT), json!(true));
    assert_eq!(
        call(&home, RECORD_METHOD, &fresh, "2026-01-01T01:00:00+00:00"),
        json!(true)
    );
    assert_eq!(call(&home, LOOKUP_METHOD, &old, AT), json!(true));
    let next = payload("call-3", "pwd");
    assert_eq!(
        call(&home, RECORD_METHOD, &next, "2026-01-01T01:00:01+00:00"),
        json!(true)
    );
    assert_eq!(call(&home, LOOKUP_METHOD, &old, AT), json!(false));
    assert_eq!(
        call(&home, LOOKUP_METHOD, &fresh, "2026-01-01T01:30:00+00:00"),
        json!(true)
    );
}

/// An approval the user gave a shell call leaves the shim a host receipt for
/// that call, once, so the approved call runs on the host rather than in the
/// box (ADR 0028).
#[cfg(unix)]
#[test]
fn an_approved_shell_call_leaves_the_shim_one_host_receipt() {
    let home = seeded_home("admitted-shell-receipt");
    std::fs::create_dir_all(home.join("shell/omp")).unwrap();
    let mut approved = payload("call-receipt", "make check");
    approved.insert("cwd".to_owned(), json!(home.to_str().unwrap()));
    approved.insert("session_id".to_owned(), json!("session-1"));
    let accepted = Some(json!("accepted"));
    let take = || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        crate::shell_receipt::take(&home, "omp", "session-1", &home, "make check", now)
    };
    let declined = call_as(
        &home,
        "omp",
        REVIEW_METHOD,
        &approved,
        AT,
        Some(json!("denied")),
    );
    assert_ne!(declined, json!(true));
    assert!(!take(), "a declined review leaves no receipt");
    let recorded = call_as(&home, "omp", REVIEW_METHOD, &approved, AT, accepted.clone());
    assert_eq!(recorded, json!(true));
    assert!(take());
    call_as(&home, "omp", REVIEW_METHOD, &approved, AT, accepted);
    assert!(
        !take(),
        "a repeated admission of the same call issues no second receipt"
    );
}

#[cfg(unix)]
#[test]
fn a_saved_approval_issues_its_receipt_from_the_relayed_call() {
    // The saved-approval producer sends only the call's identity as the
    // witness and the full call beside the relay launch.
    let home = seeded_home("admitted-relayed-receipt");
    std::fs::create_dir_all(home.join("shell/omp")).unwrap();
    let cwd = home.to_str().unwrap().to_owned();
    let admit = |witness_id: &str, relayed_id: &str| {
        let mut full = payload(relayed_id, "make check");
        full.insert("cwd".to_owned(), json!(cwd));
        full.insert("session_id".to_owned(), json!("session-1"));
        let args = json!({
            "harness": "omp",
            "payload": {"tool_name": "bash", "tool_call_id": witness_id},
            "now": AT,
            "approval_reuse_status": "accepted",
            "relay_call": {"workspace": cwd, "home_dir": cwd, "payload": full},
        });
        call_with(&home, REVIEW_METHOD, args.as_object().unwrap().clone())
    };
    let take = || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        crate::shell_receipt::take(&home, "omp", "session-1", &home, "make check", now)
    };
    assert_eq!(admit("call-other", "call-relayed"), json!(true));
    assert!(
        !take(),
        "a relayed call that is not the witness issues nothing"
    );
    assert_eq!(admit("call-relayed", "call-relayed"), json!(true));
    assert!(take());
}
