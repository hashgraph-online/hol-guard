//! The Codex live authority answers only the valid one-shot allow its request
//! names, and refuses a lookup that could spend or bypass anything.

use super::*;
use serde_json::{json, Map};

const NOW: &str = "2026-10-30T12:00:00+00:00";

#[test]
fn projected_reply_counts_the_complete_store_envelope() {
    let request_id = r#"fixture-"review""#;
    let envelope = GuardStoreResultV1 {
        schema: GUARD_STORE_RESULT_SCHEMA.to_owned(),
        request_id: request_id.to_owned(),
        request_sha256: format!("sha256:{}", "a".repeat(64)),
        status: "ok".to_owned(),
        code: "ok".to_owned(),
        payload: Some(json!({"original_input": ""})),
        outbox_generation: Some(i64::MIN),
    };
    let available = crate::MAX_NATIVE_RESPONSE_BYTES - serde_json::to_vec(&envelope).unwrap().len();
    let payload = json!({"original_input": "x".repeat(available)});
    assert!(limit_projected_reply(request_id, payload).is_some());

    let payload = json!({"original_input": "x".repeat(available + 1)});
    assert!(limit_projected_reply(request_id, payload).is_none());
}

fn allow() -> Value {
    json!({
        "action": "allow",
        "source": "approval-gate-once",
        "request_id": "req-1",
        "integrity_status": "valid",
        "approval_id": "approval-1",
    })
}

fn lookup(change: &[(&str, Value)]) -> Value {
    let mut lookup = json!({
        "schema": guard_contracts::POLICY_DECISION_LOOKUP_REQUEST_SCHEMA,
        "store_path": "/elsewhere/guard.db",
        "guard_home": "/elsewhere",
        "harness": "codex",
        "artifact_id": "codex:bash",
        "artifact_hash": "sha256:abc",
        "now": NOW,
        "consume_one_shot": false,
    });
    for (field, value) in change {
        lookup[*field] = value.clone();
    }
    lookup
}

fn resolve_with(lookup: Option<Value>) -> StoreResult<Value> {
    let connection = Connection::open_in_memory().unwrap();
    let mut args = Map::new();
    args.insert("request_id".into(), json!("req-1"));
    args.insert("now".into(), json!(NOW));
    if let Some(lookup) = lookup {
        args.insert("lookup".into(), lookup);
    }
    resolve(&connection, "/nonexistent-guard-home", &Args(&args), None)
}

#[test]
fn only_the_valid_one_shot_allow_of_this_request_answers() {
    assert!(answers(&allow(), "req-1"));
    assert!(!answers(&allow(), "req-2"));
    for (field, value) in [
        ("action", json!("block")),
        ("source", json!("approval-gate")),
        ("integrity_status", json!("invalid")),
        ("approval_id", Value::Null),
        ("request_id", Value::Null),
    ] {
        let mut decision = allow();
        decision[field] = value;
        assert!(!answers(&decision, "req-1"), "{field}");
    }
    assert!(!answers(&Value::Null, "req-1"));
}

#[test]
fn no_key_and_no_lookup_is_no_authority() {
    assert_eq!(resolve_with(None).unwrap(), Value::Null);
}

#[test]
fn a_lookup_that_cannot_read_its_store_is_no_authority() {
    assert_eq!(resolve_with(Some(lookup(&[]))).unwrap(), Value::Null);
}

#[test]
fn a_lookup_that_could_spend_or_bypass_authority_is_refused() {
    for change in [
        ("consume_one_shot", json!(true)),
        ("local_once_only", json!(true)),
        ("portable_workspace", json!("git-project:v1:caller-chosen")),
        ("unknown_field", json!(1)),
        ("integrity_key_b64", json!("a2V5")),
        ("local_once_integrity_key_b64", json!("a2V5")),
    ] {
        assert!(
            matches!(
                resolve_with(Some(lookup(std::slice::from_ref(&change)))),
                Err(StoreError::Invalid("codex_live_authority_lookup_invalid"))
            ),
            "{}",
            change.0
        );
    }
}

#[test]
fn the_lookup_gets_the_call_key_only_when_it_names_that_key() {
    assert_eq!(
        carried(Some("a2V5"), Some("key-1"), Some("key-1")),
        Some("a2V5".to_owned())
    );
    assert_eq!(carried(Some("a2V5"), Some("key-1"), Some("key-2")), None);
    assert_eq!(carried(Some("a2V5"), Some("key-1"), None), None);
    assert_eq!(carried(Some("a2V5"), None, None), None);
    assert_eq!(carried(None, Some("key-1"), Some("key-1")), None);
}

#[test]
fn a_workspace_without_a_name_has_no_portable_identity() {
    assert_eq!(identity(None, None), PortableIdentity::Absent);
    assert_eq!(
        identity(Some("  "), Some("/work")),
        PortableIdentity::Absent
    );
    let named = format!("git-project:v1:{}", "a".repeat(64));
    assert_eq!(
        identity(Some(&format!(" {named} ")), Some("/work")),
        PortableIdentity::Identity(named.clone())
    );
    assert_eq!(
        identity(Some(&named), None),
        PortableIdentity::Identity(named)
    );
}

fn native_with(extra: &[(&str, Value)]) -> StoreResult<Value> {
    let connection = Connection::open_in_memory().unwrap();
    let mut args = Map::new();
    args.insert("request_id".into(), json!("req-1"));
    args.insert("now".into(), json!(NOW));
    args.insert("native_evidence".into(), json!(true));
    for (field, value) in extra {
        args.insert((*field).into(), value.clone());
    }
    resolve(&connection, "/nonexistent-guard-home", &Args(&args), None)
}

#[test]
fn native_evidence_without_a_published_binding_asks_the_caller_for_it() {
    assert!(matches!(
        native_with(&[]),
        Err(StoreError::Invalid(EVIDENCE_REQUIRED))
    ));
}

#[test]
fn native_evidence_refuses_a_caller_key_or_lookup() {
    for field in ["lookup", "integrity_key_b64"] {
        let value = if field == "lookup" {
            lookup(&[])
        } else {
            json!("a2V5")
        };
        assert!(
            matches!(
                native_with(&[(field, value)]),
                Err(StoreError::Invalid("codex_live_authority_lookup_invalid"))
            ),
            "{field}"
        );
    }
}

#[test]
fn the_op_reports_a_missing_binding_with_a_code_the_transport_passes_on() {
    let connection = Connection::open_in_memory().unwrap();
    let mut args = Map::new();
    args.insert("request_id".into(), json!("req-1"));
    args.insert("now".into(), json!(NOW));
    args.insert("native_evidence".into(), json!(true));
    assert!(matches!(
        op(&connection, "/nonexistent-guard-home", &Args(&args), None),
        Err(StoreError::Invalid(NATIVE_EVIDENCE_REQUIRED))
    ));
    // `native_guard_store.py` keeps a resident reason only in this shape.
    let suffix = NATIVE_EVIDENCE_REQUIRED
        .strip_prefix("native_guard_store_")
        .unwrap();
    assert!(suffix.len() <= 48);
    assert!(suffix
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte == b'_'));
}

#[test]
fn preparation_projects_review_facts_and_requests_evidence_only_for_an_allow() {
    use crate::guard_store_cmd_vectors_tests::{insert_rows, run_step};
    let vectors: Value = serde_json::from_str(include_str!(
        "../testdata/guard_store/approval_read_vectors.json"
    ))
    .unwrap();
    let home = tempfile::tempdir().unwrap();
    let mut row = vectors["scenarios"][0]["rows"][0].clone();
    row["workspace"] = json!(home.path());
    let request_id = row["request_id"].as_str().unwrap();
    let source = vectors["source"].as_str().unwrap();
    let connection = Connection::open(home.path().join("guard.db")).unwrap();
    for statement in vectors["schema_sql"].as_array().unwrap() {
        connection
            .execute_batch(statement.as_str().unwrap())
            .unwrap();
    }
    insert_rows(&connection, "approval_requests", &json!([row]));
    let resolution = |action: &str| {
        connection
            .execute(
                "update approval_requests set status = 'resolved', policy_action = 'review',
                    resolution_action = ?1 where request_id = ?2",
                rusqlite::params![action, request_id],
            )
            .unwrap();
    };
    let prepare = |projected| {
        run_step(
            home.path(),
            source,
            &json!({
                "method": "prepare_codex_live_decision",
                "wire_args": {"request_id": request_id, "now": NOW, "precheck_projection": projected},
            }),
        )
    };
    resolution("block");
    let reply = prepare(false);
    assert_eq!(reply["status"], "ok", "{reply}");
    let prepared = &reply["payload"];
    assert_eq!(prepared["request"]["request_id"], request_id);
    assert_eq!(prepared["request"]["resolution_action"], "block");
    assert_eq!(prepared["request"].as_object().unwrap().len(), 5);
    assert_eq!(prepared["previous"], Value::Null);
    assert_eq!(prepared["authority_resolved"], false);

    let projected = prepare(true);
    assert_eq!(projected["status"], "ok", "{projected}");
    assert_eq!(
        projected["payload"],
        json!({
            "authority_resolved": false,
            "precheck": {
                "workspace": prepared["request"]["workspace"],
                "facts": {
                    "resolution_action": "block",
                    "row_request_id": request_id,
                    "request_id": request_id,
                    "artifact_hash": prepared["request"]["artifact_hash"],
                    "stored_envelope": prepared["request"]["action_envelope_json"],
                    "previous_status": null,
                    "previous_resolution_action": null,
                    "authority_resolved": false,
                    "hook_event_name": null,
                    "fresh_envelope": null,
                },
            },
        })
    );

    let host = json!({"tilde_home": null, "default_home": null, "cwd": null});
    let prepare_with_input = |input: Value| {
        run_step(
            home.path(),
            source,
            &json!({
                "method": "prepare_codex_live_decision",
                "wire_args": {
                    "request_id": request_id,
                    "now": NOW,
                    "precheck_projection": true,
                    "live_input": input,
                },
            }),
        )
    };
    for live_input in [
        json!({
            "hook_input": "[]",
            "adapter": {
                "harness": "codex", "event_name": "PreToolUse", "payload": ["d"],
                "host": host,
            },
        }),
        json!({"hook_input": "[]", "host": host}),
    ] {
        let combined = prepare_with_input(live_input);
        assert_eq!(combined["status"], "ok", "{combined}");
        assert_eq!(
            combined["payload"],
            json!({
                "authority_resolved": false,
                "precheck": {
                    "workspace": prepared["request"]["workspace"],
                    "facts": {"request_id": request_id, "authority_resolved": false},
                },
                "original_input": {"hook_payload": null},
            })
        );
    }

    let fallback = |native: bool| {
        run_step(
            home.path(),
            source,
            &json!({
                "method": "codex_live_allow_authority",
                "wire_args": {
                    "request_id": request_id, "now": NOW,
                    "precheck_projection": true, "native_evidence": native,
                },
            }),
        )
    };
    for native in [true, false] {
        assert_eq!(fallback(native)["payload"], projected["payload"]);
    }
    resolution("allow");
    assert_eq!(
        fallback(true)["payload"]["message"],
        NATIVE_EVIDENCE_REQUIRED
    );
    let gathered = fallback(false);
    assert_eq!(gathered["status"], "ok", "{gathered}");
    assert_eq!(gathered["payload"]["authority_resolved"], false);
    let facts = &gathered["payload"]["precheck"]["facts"];
    assert_eq!(facts["row_request_id"], request_id);
    assert_eq!(facts["resolution_action"], "allow");
    assert_eq!(facts["authority_resolved"], false);
    for projected in [false, true] {
        let reply = prepare(projected);
        assert_eq!(reply["status"], "error", "{reply}");
        assert_eq!(reply["payload"]["message"], NATIVE_EVIDENCE_REQUIRED);
    }

    for (fresh_review, expected) in [
        ("{}", EVIDENCE_REQUIRED),
        (
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}"#,
            "fresh_policy_revalidation_failed",
        ),
        ("{", "fresh_policy_revalidation_failed"),
    ] {
        let reply = run_step(
            home.path(),
            source,
            &json!({
                "method": "complete_codex_live_review",
                "wire_args": {
                    "request_id": request_id,
                    "now": NOW,
                    "fresh_review_json": fresh_review,
                    "fresh_allow_authorized": true,
                },
            }),
        );
        assert_eq!(reply["status"], "ok", "{reply}");
        assert_eq!(reply["payload"]["completed"], false, "{reply}");
        assert_eq!(reply["payload"]["error"], expected, "{reply}");
    }
}
