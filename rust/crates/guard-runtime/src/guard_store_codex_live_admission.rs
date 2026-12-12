//! Record evidence from the fresh review after the Codex continuation commits.

use std::time::Duration;

use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde_json::{json, Map, Value};

use crate::guard_store_args::Args;
use crate::native_admitted_call::{self, REVIEW_METHOD};

pub(super) fn record_completed_review(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
    verdict: Option<super::review::Verdict>,
    answer: &mut Value,
) {
    let fields = super::review::admission_fields(verdict);
    if fields.is_empty() {
        // The native verdict excludes admission, so the route need not try
        // its compatibility witness call.
        answer["review_admission_handled"] = Value::Bool(true);
        return;
    }
    let review = fields
        .iter()
        .find_map(|field| args.raw(field).and_then(Value::as_str));
    let now = args.raw("now").and_then(Value::as_str);
    if let Some((review, now)) = review.zip(now) {
        if record(connection, guard_home, now, review) {
            answer["review_admission_handled"] = Value::Bool(true);
        }
    }
}

fn record(connection: &Connection, guard_home: &str, now: &str, admission_json: &str) -> bool {
    let Ok(Value::Object(admission)) = crate::strict_json::parse(admission_json.as_bytes()) else {
        return true;
    };
    let mut canonical = Vec::new();
    let admission = Value::Object(admission);
    if guard_contracts::write_canonical_json(&admission, &mut canonical).is_err()
        || canonical != admission_json.as_bytes()
    {
        return true;
    }
    let Some(payload) = admission.get("payload").and_then(Value::as_object) else {
        return true;
    };
    let witness: Map<String, Value> = ["tool_name", "tool_use_id"]
        .into_iter()
        .filter_map(|key| {
            payload
                .get(key)
                .map(|value| (key.to_owned(), value.clone()))
        })
        .collect();
    let record = Map::from_iter([
        ("harness".to_owned(), json!("codex")),
        ("now".to_owned(), json!(now)),
        ("approval_reuse_status".to_owned(), json!("accepted")),
        ("payload".to_owned(), Value::Object(witness)),
        ("relay_call".to_owned(), admission),
    ]);
    // An optional witness must neither undo the allow nor delay its reply on
    // a second writer. If the lock is busy, the caller can use its separate
    // best-effort path. Once a write starts, do not repeat it on an uncertain reply.
    let Ok(timeout_ms) =
        connection.query_row("PRAGMA busy_timeout", [], |row| row.get::<_, u32>(0))
    else {
        return false;
    };
    if connection.busy_timeout(Duration::ZERO).is_err() {
        return false;
    }
    let handled = if let Ok(transaction) =
        Transaction::new_unchecked(connection, TransactionBehavior::Immediate)
    {
        if native_admitted_call::record_method(
            &transaction,
            guard_home,
            REVIEW_METHOD,
            &Args(&record),
        )
        .is_ok()
        {
            let _ = transaction.commit();
        }
        true
    } else {
        false
    };
    let _ = connection.busy_timeout(Duration::from_millis(u64::from(timeout_ms)));
    handled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_admission_keeps_the_committed_continuation_and_deduplicates_the_witness() {
        let connection = Connection::open_in_memory().unwrap();
        let notice = json!({"payload": {"tool_name": "Bash", "tool_use_id": "call-1"}});
        let mut admission = Vec::new();
        guard_contracts::write_canonical_json(&notice, &mut admission).unwrap();
        let admission = std::str::from_utf8(&admission).unwrap();
        let now = "2026-01-01T00:00:00+00:00";
        connection
            .execute_batch("CREATE TABLE continuation(status TEXT); INSERT INTO continuation VALUES ('resumed');")
            .unwrap();
        // Without a witness table, the already committed continuation still answers.
        assert!(record(&connection, "", now, admission));
        let status: String = connection
            .query_row("SELECT status FROM continuation", [], |row| row.get(0))
            .unwrap();
        assert_eq!(status, "resumed");

        connection
            .execute_batch(
                "CREATE TABLE guard_continuation_effects (
                    effect_key TEXT PRIMARY KEY, request_id TEXT NOT NULL, evidence_id TEXT NOT NULL,
                    event_name TEXT NOT NULL, created_at TEXT NOT NULL);",
            )
            .unwrap();
        let fields = Map::from_iter([
            ("now".to_owned(), json!(now)),
            ("fresh_review_admission_json".to_owned(), json!(admission)),
        ]);
        let mut answer = json!({"completed": true, "action": "allow"});
        let review = super::super::review::verdict(Some(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#,
        ));
        record_completed_review(&connection, "", &Args(&fields), Some(review), &mut answer);
        assert_eq!(answer["review_admission_handled"], true);
        let count: i64 = connection
            .query_row(
                "SELECT count(*) FROM guard_continuation_effects",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);

        let accepted = super::super::review::verdict(Some(
            r#"{"approval_reuse_status":"accepted","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#,
        ));
        let mut answer = json!({"completed": true, "action": "allow"});
        for _ in 0..2 {
            record_completed_review(&connection, "", &Args(&fields), Some(accepted), &mut answer);
            assert_eq!(answer["review_admission_handled"], true);
        }
        let count: i64 = connection
            .query_row(
                "SELECT count(*) FROM guard_continuation_effects",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }
}
