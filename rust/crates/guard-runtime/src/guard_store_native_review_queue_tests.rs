//! The queue write a `queue_native_review` call stands for.

use serde_json::{json, Map, Value};

use super::{Delegated, METHOD};
use crate::guard_store_db::StoreError;
use crate::hook_direct::saved_decision::review_queue::connector::Connector;

const CONNECTOR_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A call with no admitted snapshot, as the unit tests have none, whose
/// launch names no connector.
pub(super) fn delegate(args: &Map<String, Value>) -> Result<Delegated, StoreError> {
    super::delegate(METHOD, args, None, 10_000, |_| None)
}

/// A call whose launch names `connector`, within `budget_ms`.
pub(super) fn looked_up(
    args: &Map<String, Value>,
    budget_ms: u64,
    connector: Value,
) -> Result<Delegated, StoreError> {
    super::delegate(METHOD, args, None, budget_ms, move |_| {
        Connector::parse(&connector)
    })
}

/// The launch the daemon names for a non-recognition review.
fn launch() -> Value {
    json!({
        "command": "acme deploy staging",
        "cwd": "/work",
        "home_dir": "/home/u",
        "user_home": "/home/u",
        "env": {"PATH": "/home/u/.local/bin:/usr/bin"},
    })
}

/// A non-recognition review with the launch it paused.
pub(super) fn unrecognised(extra: Value) -> Map<String, Value> {
    let mut review = paused_with(json!({"observations": []}));
    review["result"]["reason_code"] = json!("native_command_review_required");
    let mut call = args(json!({"review": review, "connector_lookup": launch()}));
    for (key, value) in extra.as_object().unwrap() {
        call.insert(key.clone(), value.clone());
    }
    call
}

pub(super) fn query(payload: Value) -> Value {
    json!({
        "envelope": {
            "harness": "claude-code",
            "event_name": "PreToolUse",
            "payload": crate::hook_direct::saved_decision::review_request::tagged(&payload),
            "workspace": "/work",
            "home_dir": "/home/u",
            "devin_project_dir": null,
            "path_env": null,
            "host": {"tilde_home": "/home/u", "default_home": "/home/u", "cwd": "/work"},
        },
        "result": {"decision": "review", "reason": "Deletes files."},
        "native_receipt": null,
        "request_id": "req1",
        "approval_center_url": "http://127.0.0.1:4781/approvals",
        "guard_home": "/home/u/.hol-guard",
        "review_binding": "binding-1",
        "exact_token": null,
        "once_only_reason": "no exact action",
        "queue_group_id": null,
        "bound_bash": null,
    })
}

fn shell() -> Value {
    json!({
        "session_id": "sess-1",
        "tool_name": "Bash",
        "cwd": "/work",
        "tool_input": {"command": "rm -rf build", "description": "x".repeat(4096)},
    })
}

pub(super) fn args(extra: Value) -> Map<String, Value> {
    let mut args = json!({
        "review": query(shell()),
        "hint": null,
        "now": "2026-10-29T00:00:00+00:00",
        "return_row": true,
        "cwd": "/work",
    });
    for (key, value) in extra.as_object().unwrap() {
        args[key] = value.clone();
    }
    args.as_object().unwrap().clone()
}

#[test]
fn rejects_partial_policy_bindings_before_queueing() {
    for field in ["result", "native_receipt"] {
        let mut call = transport_call();
        call["review_input"][field]["command_extensions"] = json!({});
        assert!(matches!(
            delegate(&call),
            Err(StoreError::Invalid(
                "native_guard_store_review_request_refused"
            ))
        ));
    }
}

fn invalid(result: Result<Delegated, StoreError>) -> bool {
    matches!(
        result,
        Err(StoreError::Invalid(
            "native_guard_store_review_queue_invalid"
        ))
    )
}

#[test]
fn the_method_name_is_the_one_the_daemon_sends() {
    assert_eq!(METHOD, "queue_native_review");
}

#[test]
fn a_prompted_review_becomes_the_plain_queue_write() {
    let delegated = delegate(&args(json!({}))).unwrap();
    assert_eq!(delegated.method, "add_approval_request");
    let request = &delegated.args["request"];
    assert_eq!(request["request_id"], "req1");
    assert_eq!(request["artifact_hash"], "binding-1");
    assert_eq!(request["launch_target"], "rm -rf build");
    assert_eq!(request["extension_allow_hint"], Value::Null);
    // The query and the flags never reach the queue write; its own args do.
    for key in ["review", "hint", "silent", "claude_notice", "daemon"] {
        assert!(!delegated.args.contains_key(key), "{key}");
    }
    assert_eq!(delegated.args["now"], "2026-10-29T00:00:00+00:00");
    assert_eq!(delegated.args["return_row"], true);
    assert_eq!(delegated.args["cwd"], "/work");
}

fn transport_call() -> Map<String, Value> {
    let review = query(shell());
    let envelope = review["envelope"].as_object().unwrap();
    let mut input = review.as_object().unwrap().clone();
    input.remove("envelope");
    for key in [
        "harness",
        "event_name",
        "payload",
        "workspace",
        "home_dir",
        "devin_project_dir",
        "path_env",
        "host",
    ] {
        input.insert(key.to_owned(), envelope[key].clone());
    }
    let mut call = args(json!({}));
    call.remove("review");
    call.insert("review_input".to_owned(), Value::Object(input));
    call
}

#[test]
fn a_transport_review_input_is_built_before_the_queue_write() {
    let call = transport_call();
    let delegated = delegate(&call).unwrap();
    assert_eq!(delegated.method, "add_approval_request");
    assert_eq!(delegated.args["request"]["request_id"], "req1");
    assert_eq!(delegated.args["request"]["launch_target"], "rm -rf build");
}

#[test]
fn the_resident_store_request_id_names_a_transport_review_row() {
    let review = query(shell());
    let envelope = review["envelope"].as_object().unwrap();
    let mut input = review.as_object().unwrap().clone();
    input.remove("envelope");
    input.insert("request_id".to_owned(), Value::Null);
    for key in [
        "harness",
        "event_name",
        "payload",
        "workspace",
        "home_dir",
        "devin_project_dir",
        "path_env",
        "host",
    ] {
        input.insert(key.to_owned(), envelope[key].clone());
    }

    let mut call = args(json!({}));
    call.remove("review");
    call.insert("review_input".to_owned(), Value::Object(input));
    let delegated = super::delegate_with_request_id(
        METHOD,
        &call,
        None,
        10_000,
        Some(&format!("guard-store-{}", "a".repeat(32))),
        |_, _| None,
    )
    .unwrap();

    let request_id = delegated.args["request"]["request_id"].as_str().unwrap();
    assert_eq!(request_id.len(), 32);
    assert!(request_id
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    assert_eq!(request_id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
}

#[test]
fn arbitrary_resident_ids_remain_stable_for_direct_callers() {
    assert_eq!(
        super::resident_review_request_id("guard-store-transport-id").unwrap(),
        "guard-store-transport-id"
    );
}

#[test]
fn a_transport_review_without_a_resident_id_stays_invalid() {
    let review = query(shell());
    let envelope = review["envelope"].as_object().unwrap();
    let mut input = review.as_object().unwrap().clone();
    input.remove("envelope");
    input.insert("request_id".to_owned(), Value::Null);
    for key in [
        "harness",
        "event_name",
        "payload",
        "workspace",
        "home_dir",
        "devin_project_dir",
        "path_env",
        "host",
    ] {
        input.insert(key.to_owned(), envelope[key].clone());
    }
    let mut call = args(json!({}));
    call.remove("review");
    call.insert("review_input".to_owned(), Value::Object(input));

    assert!(invalid(super::delegate_with_request_id(
        METHOD,
        &call,
        None,
        10_000,
        None,
        |_, _| None,
    )));
}

#[path = "guard_store_native_review_queue_response_tests.rs"]
mod response_tests;
use response_tests::{stored_reply, NO_TOKEN_HOME};

#[test]
fn a_review_without_a_policy_snapshot_falls_back_to_a_silent_block() {
    let guard_home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let mut call = args(json!({"respond": {"native_review": {}}}));
    call["review"]["guard_home"] = json!(guard_home.path().to_string_lossy());
    call["review"]["envelope"]["workspace"] = json!(workspace.path().to_string_lossy());
    let delegated = delegate(&call).unwrap();
    assert_eq!(
        delegated.method,
        "add_silent_native_review_approval_request"
    );
    assert_eq!(delegated.args["daemon"], true);
}

fn paused_with(extensions: Value) -> Value {
    let mut review = query(shell());
    review["result"]["command_extensions"] = extensions;
    review
}

pub(super) fn local_cli() -> Value {
    json!({
        "cli_id": "local-cli.acme@1+x",
        "identity_hash": CONNECTOR_HASH,
        "name": " acme ",
        "surface": "cli",
        "queue_group_id": format!("connector:{CONNECTOR_HASH}:0123456789abcdef"),
    })
}

#[test]
fn a_missing_hint_is_stored_as_none() {
    let mut without = args(json!({}));
    without.remove("hint");
    let delegated = delegate(&without).unwrap();
    assert_eq!(
        delegated.args["request"]["extension_allow_hint"],
        Value::Null
    );
}

#[test]
fn a_review_without_extension_evidence_has_no_hint() {
    let delegated = delegate(&args(json!({"hint": {"deadline_left_ms": 2_350}}))).unwrap();
    assert_eq!(
        delegated.args["request"]["extension_allow_hint"],
        Value::Null
    );
}

#[test]
fn a_connector_review_queues_under_its_group_with_its_setup_hint() {
    let call = unrecognised(json!({"hint": {"deadline_left_ms": 2_350}}));
    let delegated = looked_up(&call, 10_000, local_cli()).unwrap();
    assert!(!delegated.args.contains_key("connector_lookup"));
    let request = &delegated.args["request"];
    assert_eq!(request["queue_group_id"], local_cli()["queue_group_id"]);
    let hint = &request["extension_allow_hint"];
    assert_eq!(hint["schema"], "guard.connector-setup-hint.v1");
    assert_eq!(hint["cli_id"], "local-cli.acme@1+x");
    assert_eq!(hint["display_name"], "acme");
    assert_eq!(hint["risk_classes"], json!([]));
}

#[test]
fn the_hint_never_spends_the_time_the_write_needs() {
    let call = unrecognised(json!({"hint": {"deadline_left_ms": 2_350}}));
    let delegated = looked_up(&call, 350, local_cli()).unwrap();
    assert_eq!(
        delegated.args["request"]["extension_allow_hint"],
        Value::Null
    );
    let delegated = looked_up(&call, 1_000, local_cli()).unwrap();
    assert_eq!(
        delegated.args["request"]["extension_allow_hint"]["schema"],
        "guard.connector-setup-hint.v1"
    );
}

#[test]
fn a_launch_that_names_no_local_cli_stays_an_ordinary_review() {
    let mut mcp = local_cli();
    mcp["surface"] = json!("mcp");
    let call = unrecognised(json!({"hint": {"deadline_left_ms": 2_350}}));
    let delegated = looked_up(&call, 10_000, mcp).unwrap();
    let request = &delegated.args["request"];
    assert_eq!(request["queue_group_id"], Value::Null);
    assert_eq!(request["extension_allow_hint"], Value::Null);
    let reply = delegated.with_response(stored_reply(), NO_TOKEN_HOME);
    assert!(reply.get("connector_setup").is_none());
}

#[test]
fn only_a_non_recognition_review_looks_up_its_launch() {
    let mut call = unrecognised(json!({}));
    call["review"]["result"]["reason_code"] = json!("native_network_review");
    let delegated = super::delegate(METHOD, &call, None, 10_000, |_| -> Option<Connector> {
        panic!("a review with a risk signal looked up its launch")
    })
    .unwrap();
    assert_eq!(delegated.args["request"]["queue_group_id"], Value::Null);
    let mut call = unrecognised(json!({}));
    call.remove("connector_lookup");
    let delegated = super::delegate(METHOD, &call, None, 10_000, |_| -> Option<Connector> {
        panic!("a review without its launch looked it up")
    })
    .unwrap();
    assert_eq!(delegated.args["request"]["queue_group_id"], Value::Null);
}

#[test]
fn the_lookup_asks_about_the_launch_in_the_store_the_call_names() {
    let store: guard_contracts::GuardStoreRequestV1 = serde_json::from_value(json!({
        "schema": "guard-store-request.v1",
        "request_id": "store-1",
        "store_path": "/home/u/.hol-guard/guard.db",
        "guard_home": "/home/u/.hol-guard",
        "method": METHOD,
        "source": "local",
        "busy_timeout_ms": 5_000,
        "args": {},
    }))
    .unwrap();
    let ask: super::LookupAsk = serde_json::from_value(launch()).unwrap();
    let request = ask.request(&store);
    assert_eq!(request.schema, "guard-local-cli-hook-request.v1");
    assert_eq!(request.request_id, "local-cli-hook-store-1");
    assert_eq!(request.store_path, store.store_path);
    assert_eq!(request.guard_home, store.guard_home);
    assert_eq!(request.source, "local");
    assert_eq!(request.busy_timeout_ms, 250);
    assert_eq!(request.command, "acme deploy staging");
    assert_eq!(request.cwd, "/work");
    assert_eq!(request.home_dir.as_deref(), Some("/home/u"));
    assert_eq!(request.env["PATH"], "/home/u/.local/bin:/usr/bin");
    assert_eq!(request.current_action, "review");
    assert_eq!(request.current_reason_code, None);
    assert!(request.grant_allowed);
}

#[test]
fn a_silent_review_becomes_the_daemon_write() {
    let delegated = delegate(&args(json!({"silent": true}))).unwrap();
    assert_eq!(
        delegated.method,
        "add_silent_native_review_approval_request"
    );
    assert_eq!(delegated.args["daemon"], true);
}

#[test]
fn a_claude_review_carries_its_notice_facts_and_key() {
    let delegated = delegate(&args(json!({
        "claude_notice": true,
        "integrity_key_b64": "a2V5",
        "integrity_key_id": "kid",
    })))
    .unwrap();
    assert_eq!(delegated.method, "add_claude_approval_request");
    assert_eq!(delegated.args["integrity_key_b64"], "a2V5");
    assert_eq!(delegated.args["integrity_key_id"], "kid");
    let request = &delegated.args["request"];
    // Only what the notice reads: the full hook payload stays out.
    assert_eq!(
        delegated.args["claude_review"],
        json!({
            "harness": "claude-code",
            "hook_payload": {
                "session_id": "sess-1",
                "tool_name": "Bash",
                "tool_input": {"command": "rm -rf build"},
            },
            "reason": "Deletes files.",
            "review_binding": "binding-1",
            "config_path": request["config_path"],
            "source_scope": request["source_scope"],
        })
    );
}

#[test]
fn a_claude_review_without_a_key_queues_without_a_notice() {
    let delegated = delegate(&args(json!({"claude_notice": true}))).unwrap();
    assert_eq!(delegated.method, "add_approval_request");
    assert!(!delegated.args.contains_key("claude_review"));
}

#[test]
fn a_key_without_a_notice_is_dropped() {
    let delegated = delegate(&args(json!({
        "integrity_key_b64": "a2V5",
        "integrity_key_id": "kid",
    })))
    .unwrap();
    assert_eq!(delegated.method, "add_approval_request");
    assert!(!delegated.args.contains_key("integrity_key_b64"));
    assert!(!delegated.args.contains_key("integrity_key_id"));
}
