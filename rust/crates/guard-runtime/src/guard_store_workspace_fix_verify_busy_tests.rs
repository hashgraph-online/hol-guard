//! Exercise actual store evaluation under a second WAL writer, before any
//! proposal or outbox mutation. The explicit refusal is bound to this call.

use super::*;
use guard_contracts::{GuardStoreRequestV1, GUARD_STORE_REQUEST_SCHEMA};

#[test]
fn positive_probe_with_contended_writer_defers_only_the_new_verification() {
    let temporary = tempfile::tempdir().expect("temporary store");
    let path = temporary.path().join("guard.db");
    let writer = Connection::open(&path).expect("writer");
    writer.execute_batch(super::super::SCHEMA).expect("schema");
    writer
        .execute_batch("PRAGMA journal_mode=WAL")
        .expect("wal");
    writer
        .execute_batch(
            "create table guard_review_outbox_events (
        stream_sequence integer primary key, payload_json text, payload_hash text,
        oauth_source text, oauth_subject_hash text, workspace_id text,
        machine_id text, machine_installation_id text);
        insert into guard_review_outbox_events (stream_sequence, payload_json, payload_hash)
        values (1, '{}', '');",
        )
        .expect("unfinalized outbox");
    proposal(&writer, "p", "applied", 1, "");
    assessed(&writer, "newer", 20, complete(), json!([]));
    let request = |method: &str, args: Value| -> GuardStoreRequestV1 {
        serde_json::from_value(json!({
            "schema": GUARD_STORE_REQUEST_SCHEMA, "request_id": "busy-before-begin",
            "store_path": path.to_str().expect("store path"),
            "guard_home": temporary.path().to_str().expect("home path"),
            "method": method, "source": "default", "busy_timeout_ms": 20,
            "args": args,
        }))
        .expect("store request")
    };
    let evaluate = |request: &GuardStoreRequestV1| -> Value {
        serde_json::from_slice(
            &crate::guard_store_op::evaluate_guard_store_request(request)
                .expect("typed store reply"),
        )
        .expect("reply")
    };
    writer
        .execute_batch("BEGIN IMMEDIATE")
        .expect("other writer holds lock");
    let pending = request(
        "workspace_fix_verification_pending",
        json!({"codebase_key":"c","worktree_key":"w"}),
    );
    let probe = evaluate(&pending);
    assert_eq!(probe["payload"], true);
    assert_eq!(probe["outbox_generation"], Value::Null);
    let verification = request(
        "verify_workspace_fix_proposals",
        json!({"codebase_key":"c","worktree_key":"w","now_ms":40}),
    );
    let deferred = evaluate(&verification);
    assert_eq!(deferred["status"], "ok");
    assert_eq!(deferred["payload"], false);
    assert_eq!(deferred["request_id"], verification.request_id);
    assert_eq!(
        deferred["request_sha256"],
        crate::guard_store_op::request_digest(&verification).expect("digest")
    );
    assert_eq!(deferred["outbox_generation"], Value::Null);
    let malformed = request(
        "verify_workspace_fix_proposals",
        json!({"codebase_key":"c","worktree_key":"w"}),
    );
    let invalid = evaluate(&malformed);
    assert_eq!(invalid["status"], "error");
    assert_eq!(invalid["code"], "native_guard_store_invalid");
    assert_eq!(
        invalid["payload"]["message"],
        "native_guard_store_args_invalid"
    );
    assert_eq!(invalid["outbox_generation"], Value::Null);
    let old = request(
        "settle_workspace_fix_proposals",
        json!({"codebase_key":"c","worktree_key":"w","run_id":"newer","now_ms":40,"updates":[]}),
    );
    let refusal = evaluate(&old);
    assert_eq!(refusal["status"], "error");
    assert_eq!(refusal["code"], "native_guard_store_busy");
    assert_eq!(state_of(&writer, "p"), ("applied".to_owned(), None));
    let hash: String = writer
        .query_row(
            "select payload_hash from guard_review_outbox_events where stream_sequence=1",
            [],
            |r| r.get(0),
        )
        .expect("outbox hash");
    assert!(hash.is_empty(), "deferred write finalized outbox");
    writer.execute_batch("COMMIT").expect("release writer");
    writer
        .execute(
            "update workspace_assessment_runs set dirty_generation = 0.5",
            [],
        )
        .expect("malformed run");
    let deferred = evaluate(&verification);
    assert_eq!(deferred["status"], "ok");
    assert_eq!(deferred["payload"], false);
    assert_eq!(deferred["outbox_generation"], Value::Null);
    assert_eq!(state_of(&writer, "p"), ("applied".to_owned(), None));
    let hash: String = writer
        .query_row(
            "select payload_hash from guard_review_outbox_events where stream_sequence=1",
            [],
            |r| r.get(0),
        )
        .expect("outbox hash");
    assert!(hash.is_empty(), "refusal after BEGIN finalized outbox");
    writer
        .execute(
            "update workspace_assessment_runs set dirty_generation = 1",
            [],
        )
        .expect("restore run");
    let completed = evaluate(&verification);
    assert_eq!(completed["status"], "ok");
    assert_eq!(completed["payload"], true);
    assert_eq!(
        state_of(&writer, "p"),
        ("verified_fixed".to_owned(), Some("newer".to_owned()))
    );
}
