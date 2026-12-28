//! Fresh-only outbox declaration within the private recovery transaction.

use super::{
    finish_outbox, has_column, invalid, outbox_base, preflight, sql, table_exists, BINDING,
    RETIRED_MARKER,
};
use crate::guard_store_db::StoreResult;
use rusqlite::Transaction;

/// No historical rows or marker may enter the fresh recovery-stage route.
/// Keep the same declarations, retired marker and trigger order, without
/// compiling the historical raw-cell conversion into the production stage.
pub(super) fn outbox(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    for table in [
        "guard_live_request_outbox",
        "guard_review_outbox_events",
        "guard_review_outbox_request_sequences",
        "guard_review_outbox_wake_state",
    ] {
        if table_exists(transaction, table)? {
            return Err(invalid());
        }
    }
    if transaction
        .prepare("select 1 from approval_requests limit 1")?
        .exists([])?
        || transaction
            .prepare("select 1 from sync_state where state_key=?")?
            .exists([RETIRED_MARKER])?
    {
        return Err(invalid());
    }
    outbox_base(transaction)?;
    for name in BINDING {
        if !has_column(transaction, "guard_review_outbox_request_sequences", name)? {
            return Err(invalid());
        }
    }
    transaction.execute(sql::MIGRATE_MARKER, [RETIRED_MARKER, now])?;
    finish_outbox(transaction, now)
}

/// Fresh stage must never have an event to rehash or a changed wake epoch.
pub(super) fn finalize(transaction: &Transaction<'_>) -> StoreResult<i64> {
    preflight(transaction)?;
    for table in [
        "approval_requests",
        "guard_review_outbox_events",
        "guard_review_outbox_request_sequences",
    ] {
        if transaction
            .prepare(&format!("select 1 from {table} limit 1"))?
            .exists([])?
        {
            return Err(invalid());
        }
    }
    let generation = crate::guard_store_op::outbox_generation(transaction)?;
    if generation != 0 {
        return Err(invalid());
    }
    Ok(generation)
}
