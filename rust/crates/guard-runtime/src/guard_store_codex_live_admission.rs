//! Record evidence from the fresh review after the Codex continuation commits.

use std::time::Duration;

use guard_command::hook_adapter_value::OValue;
use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde_json::{json, Map, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::StoreResult;
use crate::native_admitted_call::{self, REVIEW_METHOD};

pub(super) fn record_completed_review(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
    original: Option<Value>,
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
    let Some(now) = args.raw("now").and_then(Value::as_str) else {
        return;
    };
    let handled = if let Some(original) = original {
        record_admission(connection, guard_home, now, original)
    } else if let Some(review) = fields
        .iter()
        .find_map(|field| args.raw(field).and_then(Value::as_str))
    {
        record(connection, guard_home, now, review)
    } else {
        false
    };
    if handled {
        answer["review_admission_handled"] = Value::Bool(true);
    }
}

pub(super) fn prepare_original_admission(
    args: &Args<'_>,
    request: &Value,
    verdict: Option<super::review::Verdict>,
) -> Option<Value> {
    if request["resolution_action"] != "allow"
        || !matches!(verdict, Some(super::review::Verdict::AllowedWithAdmission))
    {
        return None;
    }
    original_admission(request, args.raw("original_review_input")?)
}

/// Rebuild the relay witness from the same raw action the fresh worker received.
/// The stored request supplies the workspace. This projection cannot spend
/// authority, and its witness is recorded only after successful settlement.
fn original_admission(request: &Value, input: &Value) -> Option<Value> {
    let request_id = request.get("request_id")?.as_str()?;
    let original = input.get("original")?;
    let prepared = crate::hook_artifact_compose_codex_live_allow::prepared_precheck(
        request,
        &Value::Null,
        request_id,
        true,
    );
    let workspace = prepared.get("workspace")?;
    if input.get("workspace")? != workspace {
        return None;
    }
    let projected =
        crate::hook_adapter_op::codex_live_input::store_projection(original, &prepared)?;
    if projected["precheck"]["review_required"] != true {
        return None;
    }
    let payload @ OValue::Map(_) = OValue::from_wire(projected.get("hook_payload")?).ok()? else {
        return None;
    };
    let payload = crate::strict_json_value(payload.compact_json().as_bytes()).ok()?;
    Some(json!({
        "payload": payload,
        "workspace": workspace,
        "home_dir": original.get("home_dir")?,
    }))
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
    record_admission(connection, guard_home, now, admission)
}

fn record_admission(
    connection: &Connection,
    guard_home: &str,
    now: &str,
    admission: Value,
) -> bool {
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
        if record_in_transaction(&transaction, guard_home, now, &admission).is_ok() {
            let _ = transaction.commit();
        }
        true
    } else {
        false
    };
    let _ = connection.busy_timeout(Duration::from_millis(u64::from(timeout_ms)));
    handled
}

/// Write the native witness under the same lock as the approval spend.
pub(super) fn record_in_transaction(
    connection: &Connection,
    guard_home: &str,
    now: &str,
    admission: &Value,
) -> StoreResult<()> {
    let Some(payload) = admission.get("payload").and_then(Value::as_object) else {
        return Ok(());
    };
    let witness = ["tool_name", "tool_use_id"]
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
        ("relay_call".to_owned(), admission.clone()),
    ]);
    native_admitted_call::record_method(connection, guard_home, REVIEW_METHOD, &Args(&record))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_witness_uses_the_approved_action_and_stored_workspace() {
        let host = json!({"tilde_home":null, "default_home":null, "cwd":null});
        let envelope_request = json!({
            "operation": "hook_adapter",
            "request": {
                "schema": guard_contracts::HOOK_ADAPTER_REQUEST_SCHEMA,
                "request_id": "fixture-envelope",
                "query": {
                    "kind": "action_envelope",
                    "harness": "codex",
                    "event_name": "PreToolUse",
                    "payload": ["d", "hook_event_name", "PreToolUse", "tool_name", "Bash",
                        "tool_use_id", "call-1", "tool_input", ["d", "command", "echo fixture"]],
                    "workspace": null,
                    "home_dir": null,
                    "path_env": null,
                    "devin_project_dir": null,
                    "host": host,
                },
            },
        });
        let reply = crate::resident_protocol::evaluate_resident_bytes(
            envelope_request.to_string().as_bytes(),
            None,
        )
        .unwrap();
        let reply: Value = serde_json::from_slice(&reply).unwrap();
        let envelope = OValue::from_wire(&reply["payload"]).unwrap();
        let stored: Value = serde_json::from_str(&envelope.compact_json()).unwrap();
        let request = json!({
            "request_id": "test-review",
            "resolution_action": "allow",
            "artifact_hash": "test-command-hash",
            "action_envelope_json": stored,
            "workspace": null,
        });
        let payload = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "call-1",
            "tool_input": {"command": "echo fixture"},
        });
        let mut input = json!({
            "original": {"hook_input": payload.to_string(), "home_dir": null, "host": host},
            "workspace": null,
        });
        assert_eq!(
            original_admission(&request, &input),
            Some(json!({
                "payload": payload, "workspace": null, "home_dir": null,
            }))
        );
        input["workspace"] = json!("other-workspace");
        assert!(original_admission(&request, &input).is_none());
        input["workspace"] = Value::Null;
        let mut changed = payload;
        changed["tool_input"]["command"] = json!("echo changed");
        input["original"]["hook_input"] = json!(changed.to_string());
        assert!(original_admission(&request, &input).is_none());
    }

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
        record_completed_review(
            &connection,
            "",
            &Args(&fields),
            None,
            Some(review),
            &mut answer,
        );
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
            record_completed_review(
                &connection,
                "",
                &Args(&fields),
                None,
                Some(accepted),
                &mut answer,
            );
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
