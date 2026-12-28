//! Complete ordered standalone schema engine integration proof.
//! Test-only; no runtime selection, live store, permission repair, wake
//! notification, credential provisioning, or recovery activation.

use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::guard_store_db::StoreError;
use crate::sqlite_store_approval_schema as approval;
use crate::sqlite_store_auxiliary_schema as auxiliary;
use crate::sqlite_store_command_activity_schema as activity;
use crate::sqlite_store_general_schema as general;
use crate::sqlite_store_local_cli_schema as local;
use crate::sqlite_store_maintenance_schema as maintenance;
use crate::sqlite_store_receipt_schema as receipt;
use crate::sqlite_store_shadow_schema as shadow;
use crate::sqlite_store_workspace_workflow_schema as structural;

#[derive(Debug)]
enum Cause {
    Store(StoreError),
    Local(local::LocalCliError),
}

impl From<StoreError> for Cause {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<rusqlite::Error> for Cause {
    fn from(error: rusqlite::Error) -> Self {
        StoreError::from(error).into()
    }
}

impl From<local::LocalCliError> for Cause {
    fn from(error: local::LocalCliError) -> Self {
        Self::Local(error)
    }
}

/// A committed cleanup failure can never masquerade as a failed migration.
/// No unsuccessful outcome returns a reusable dedicated connection.
#[derive(Debug)]
enum Failure {
    BeforeStart(rusqlite::Error),
    RolledBack(Cause),
    RollbackUncertain {
        cause: Cause,
        cleanup: Box<rusqlite::Error>,
    },
    CommitUncertain(rusqlite::Error),
    CommittedNeedsReadback(rusqlite::Error),
}

fn phases(
    transaction: &Transaction<'_>,
    clock: &mut impl FnMut() -> String,
    outbox_clock: &mut impl FnMut() -> String,
    verifier_ready: bool,
) -> Result<i64, Cause> {
    approval::preflight(transaction)?;
    general::before_receipts(transaction)?;
    receipt::base(transaction)?;
    general::after_receipts(transaction)?;
    auxiliary::resume_base(transaction)?;
    general::connect_base(transaction)?;
    approval::base(transaction)?;
    general::cache_base(transaction)?;
    general::threat_matches_base(transaction)?;
    receipt::native_base(transaction)?;
    receipt::binding(transaction, &clock())?;
    auxiliary::resume(transaction)?;
    activity::migrate(transaction, clock)?;
    auxiliary::evidence(transaction)?;
    // Preserve the old bootstrap's non-strict extension path; the strict
    // writer still refuses an incompatible marker. No authority activation.
    let _compatible = crate::extension_control_authority_op::bootstrap_schema(transaction)?;
    local::migrate(transaction, verifier_ready)?;
    structural::bash(transaction, &clock())?;
    structural::workspace_assessment(transaction, &clock())?;
    structural::workspace_fixes(transaction, &clock())?;
    structural::workflow(transaction, &clock())?;
    shadow::migrate(transaction, &clock())?;
    auxiliary::mcp_requests(transaction)?;
    general::cache_indexes(transaction, clock)?;
    general::policy_columns_and_indexes(transaction)?;
    receipt::migrate_receipts(transaction, clock)?;
    approval::migrate_requests(transaction, clock)?;
    approval::outbox(transaction, &outbox_clock())?;
    approval::after_outbox(transaction, clock)?;
    receipt::rollups(transaction, clock)?;
    general::attachments_and_device(transaction, clock)?;
    maintenance::migrate(transaction, clock)?;
    general::final_marker(transaction, clock)?;
    approval::reopen_wait_timeout(transaction)?;
    Ok(approval::finalize(transaction)?)
}

/// Test-only outcome seam. The caller owns the connection and the transaction
/// runs only once. The injected postcommit cleanup is used solely to prove a
/// successful COMMIT is not a safe retry when restoration fails.
fn owned(
    mut connection: Connection,
    run: impl FnOnce(&Transaction<'_>) -> Result<i64, Cause>,
    cleanup: impl FnOnce(&Connection, bool) -> rusqlite::Result<()>,
) -> Result<(Connection, Option<i64>), Failure> {
    if !connection.is_autocommit() {
        return Err(Failure::BeforeStart(rusqlite::Error::InvalidQuery));
    }
    let prior = receipt::foreign_keys(&connection).map_err(Failure::BeforeStart)?;
    receipt::set_foreign_keys(&connection, false).map_err(Failure::BeforeStart)?;
    let initial_changes = connection.total_changes();
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(Failure::BeforeStart)?;
    let generation = match run(&transaction) {
        Ok(generation) => generation,
        Err(cause) => {
            return match transaction.rollback() {
                Ok(()) => Err(Failure::RolledBack(cause)),
                Err(cleanup) => Err(Failure::RollbackUncertain {
                    cause,
                    cleanup: Box::new(cleanup),
                }),
            }
        }
    };
    transaction.commit().map_err(Failure::CommitUncertain)?;
    if !connection.is_autocommit() {
        return Err(Failure::CommittedNeedsReadback(
            rusqlite::Error::InvalidQuery,
        ));
    }
    cleanup(&connection, prior).map_err(Failure::CommittedNeedsReadback)?;
    if !connection.is_autocommit()
        || receipt::foreign_keys(&connection).map_err(Failure::CommittedNeedsReadback)? != prior
    {
        return Err(Failure::CommittedNeedsReadback(
            rusqlite::Error::InvalidQuery,
        ));
    }
    let changed = connection.total_changes() > initial_changes;
    Ok((connection, changed.then_some(generation)))
}

fn bootstrap(
    connection: Connection,
    clock: &mut impl FnMut() -> String,
    outbox_clock: &mut impl FnMut() -> String,
    verifier_ready: bool,
) -> Result<(Connection, Option<i64>), Failure> {
    owned(
        connection,
        |transaction| phases(transaction, clock, outbox_clock, verifier_ready),
        receipt::set_foreign_keys,
    )
}

#[cfg(test)]
#[path = "sqlite_store_complete_schema_engine_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "sqlite_store_complete_schema_recovery_parity_tests.rs"]
mod recovery_parity_tests;
