//! Transaction acquisition and outbox finalization for the resident store.

use std::time::Duration;

use rusqlite::{Connection, ErrorCode};
use serde_json::Value;

use crate::guard_store_args::Args;
use crate::guard_store_db::{exec, query_all, query_one, text, StoreResult};
use crate::guard_store_outbox_identity::payload_digest;

/// Only verification can explicitly defer before the writer starts. A
/// contended store must not hide a batch that the historical read/runner
/// path cannot settle at all. The old path keeps the configured wait for
/// its own real settlement, without paying two busy timeouts.
pub(super) fn begin_write(
    connection: &Connection,
    method: &str,
    request_method: &str,
    args: &Args<'_>,
    busy_timeout_ms: u64,
) -> StoreResult<bool> {
    if method != "verify_workspace_fix_proposals" || request_method != method {
        connection.execute_batch("BEGIN IMMEDIATE")?;
        return Ok(true);
    }
    // The same exact fields the dispatched verifier requires: contention
    // must not turn an invalid request into a compatibility refusal.
    args.int("now_ms")?;
    args.str("codebase_key")?;
    args.str("worktree_key")?;
    connection.busy_timeout(Duration::ZERO)?;
    let acquired = connection.execute_batch("BEGIN IMMEDIATE");
    // Restore on every path, including a failed acquisition. Never return
    // a deferral after opening a transaction, even if restoring fails.
    if let Err(error) = connection.busy_timeout(Duration::from_millis(busy_timeout_ms)) {
        if acquired.is_ok() {
            let _ = connection.execute_batch("ROLLBACK");
        }
        return Err(error.into());
    }
    match acquired {
        Ok(()) => Ok(true),
        Err(error)
            if connection.is_autocommit()
                && matches!(
                    error.sqlite_error_code(),
                    Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}

/// Finalize empty trigger-written payload digests, then commit.
pub(super) fn finalize_and_commit(
    connection: &Connection,
    in_transaction: bool,
) -> StoreResult<()> {
    let pending = query_one(
        connection,
        "select 1 as present from guard_review_outbox_events where payload_hash = '' limit 1",
        &[],
    )?
    .is_some();
    if pending && !in_transaction {
        connection.execute_batch("BEGIN IMMEDIATE")?;
    }
    if pending {
        finalize_payload_hashes(connection)?;
    }
    if in_transaction || pending {
        connection.execute_batch("COMMIT")?;
    }
    Ok(())
}

fn finalize_payload_hashes(connection: &Connection) -> StoreResult<()> {
    let null = Value::Null;
    let rows = query_all(
        connection,
        "select stream_sequence, payload_json, oauth_source, oauth_subject_hash, \
         workspace_id, machine_id, machine_installation_id \
         from guard_review_outbox_events where payload_hash = ''",
        &[],
    )?;
    for row in &rows {
        let field = |name: &str| row.get(name).unwrap_or(&null);
        let digest = payload_digest(
            text(row, "payload_json"),
            [
                field("oauth_source"),
                field("oauth_subject_hash"),
                field("workspace_id"),
                field("machine_id"),
                field("machine_installation_id"),
            ],
        );
        exec(
            connection,
            "update guard_review_outbox_events set payload_hash = ? where stream_sequence = ?",
            &[Value::from(digest), field("stream_sequence").clone()],
        )?;
    }
    Ok(())
}

pub(crate) fn outbox_generation(connection: &Connection) -> StoreResult<i64> {
    let table = query_one(
        connection,
        "select 1 as present from sqlite_master \
         where type = 'table' and name = 'guard_review_outbox_wake_state'",
        &[],
    )?;
    if table.is_none() {
        return Ok(0);
    }
    Ok(query_one(
        connection,
        "select generation from guard_review_outbox_wake_state where singleton = 1",
        &[],
    )?
    .map_or(0, |row| crate::guard_store_db::int(&row, "generation")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_an_unstarted_busy_transaction_is_a_deferral() {
        let connection = Connection::open_in_memory().expect("store");
        let fields = json!({"codebase_key":"c","worktree_key":"w","now_ms":1});
        let args = Args(fields.as_object().expect("args"));
        connection
            .execute_batch("BEGIN")
            .expect("prior transaction");
        // An existing transaction is not a safe deferral. Restore the
        // configured wait and leave ownership of that transaction alone.
        assert!(begin_write(
            &connection,
            "verify_workspace_fix_proposals",
            "verify_workspace_fix_proposals",
            &args,
            77
        )
        .is_err());
        assert!(!connection.is_autocommit());
        let timeout: i64 = connection
            .pragma_query_value(None, "busy_timeout", |row| row.get(0))
            .expect("busy timeout");
        assert_eq!(timeout, 77);
        connection
            .execute_batch("ROLLBACK")
            .expect("prior rollback");
        assert!(begin_write(
            &connection,
            "verify_workspace_fix_proposals",
            "verify_workspace_fix_proposals",
            &args,
            77
        )
        .expect("acquire"));
        assert!(!connection.is_autocommit());
        connection.execute_batch("ROLLBACK").expect("rollback");
    }
}
