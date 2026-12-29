//! Ordered schema engine for fresh private recovery staging.
//! Historical initialization remains test-only. No live-store dispatch,
//! permission repair, wake notification or credential provisioning.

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
    #[cfg(test)]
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

#[cfg(test)]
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

#[derive(Clone, Copy)]
enum MaintenanceProfile {
    #[cfg(test)]
    Historical,
    GeneratedFreshStage,
}

fn phases(
    transaction: &Transaction<'_>,
    clock: &mut impl FnMut() -> String,
    outbox_clock: &mut impl FnMut() -> String,
    extension: impl FnOnce(&Transaction<'_>) -> Result<(), Cause>,
    local_cli: impl FnOnce(&Transaction<'_>) -> Result<(), Cause>,
    maintenance_profile: MaintenanceProfile,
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
    match maintenance_profile {
        #[cfg(test)]
        MaintenanceProfile::Historical => receipt::native_base(transaction)?,
        MaintenanceProfile::GeneratedFreshStage => receipt::native_base_fresh(transaction, clock)?,
    }
    receipt::binding(transaction, &clock())?;
    match maintenance_profile {
        #[cfg(test)]
        MaintenanceProfile::Historical => auxiliary::resume(transaction)?,
        MaintenanceProfile::GeneratedFreshStage => auxiliary::resume_fresh(transaction)?,
    }
    activity::migrate(transaction, clock)?;
    match maintenance_profile {
        #[cfg(test)]
        MaintenanceProfile::Historical => auxiliary::evidence(transaction)?,
        MaintenanceProfile::GeneratedFreshStage => auxiliary::evidence_fresh(transaction)?,
    }
    extension(transaction)?;
    local_cli(transaction)?;
    structural::bash(transaction, &clock())?;
    structural::workspace_assessment(transaction, &clock())?;
    structural::workspace_fixes(transaction, &clock())?;
    structural::workflow(transaction, &clock())?;
    match maintenance_profile {
        #[cfg(test)]
        MaintenanceProfile::Historical => shadow::migrate(transaction, &clock())?,
        MaintenanceProfile::GeneratedFreshStage => shadow::migrate_fresh(transaction, &clock())?,
    }
    auxiliary::mcp_requests(transaction)?;
    general::cache_indexes(transaction, clock)?;
    general::policy_columns_and_indexes(transaction)?;
    match maintenance_profile {
        #[cfg(test)]
        MaintenanceProfile::Historical => receipt::migrate_receipts(transaction, clock)?,
        MaintenanceProfile::GeneratedFreshStage => {
            receipt::migrate_receipts_fresh(transaction, clock)?
        }
    }
    match maintenance_profile {
        #[cfg(test)]
        MaintenanceProfile::Historical => approval::migrate_requests(transaction, clock)?,
        MaintenanceProfile::GeneratedFreshStage => {
            approval::migrate_requests_fresh(transaction, clock)?
        }
    }
    match maintenance_profile {
        #[cfg(test)]
        MaintenanceProfile::Historical => approval::outbox(transaction, &outbox_clock())?,
        MaintenanceProfile::GeneratedFreshStage => {
            approval::outbox_fresh(transaction, &outbox_clock())?
        }
    }
    approval::after_outbox(transaction, clock)?;
    receipt::rollups(transaction, clock)?;
    general::attachments_and_device(transaction, clock)?;
    match maintenance_profile {
        #[cfg(test)]
        MaintenanceProfile::Historical => maintenance::migrate(transaction, clock)?,
        MaintenanceProfile::GeneratedFreshStage => {
            maintenance::migrate_fresh_stage(transaction, clock)?
        }
    }
    general::final_marker(transaction, clock)?;
    match maintenance_profile {
        #[cfg(test)]
        MaintenanceProfile::Historical => approval::reopen_wait_timeout(transaction)?,
        MaintenanceProfile::GeneratedFreshStage => {
            // Even a zero-row UPDATE can initialize an AUTOINCREMENT
            // sequence through a compiled approval-request trigger. The
            // generated recovery schema has no requests or sequence rows.
            if transaction
                .prepare("select 1 from approval_requests limit 1")?
                .exists([])?
            {
                return Err(StoreError::Invalid("staged_schema_requests_not_empty").into());
            }
        }
    }
    match maintenance_profile {
        #[cfg(test)]
        MaintenanceProfile::Historical => Ok(approval::finalize(transaction)?),
        MaintenanceProfile::GeneratedFreshStage => Ok(approval::finalize_fresh(transaction)?),
    }
}

/// Dedicated transaction outcome seam. The caller owns the connection and the transaction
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

#[cfg(test)]
fn bootstrap(
    connection: Connection,
    clock: &mut impl FnMut() -> String,
    outbox_clock: &mut impl FnMut() -> String,
    verifier_ready: bool,
) -> Result<(Connection, Option<i64>), Failure> {
    owned(
        connection,
        |transaction| {
            phases(
                transaction,
                clock,
                outbox_clock,
                |transaction| {
                    // Preserve non-strict historical bootstrap for existing
                    // stores in the migration tests only.
                    let _compatible =
                        crate::extension_control_authority_op::bootstrap_schema(transaction)?;
                    Ok(())
                },
                |transaction| Ok(local::migrate(transaction, verifier_ready)?),
                MaintenanceProfile::Historical,
            )
        },
        receipt::set_foreign_keys,
    )
}

/// Fresh staged recovery, never live startup. No historical local CLI
/// migration/regroup callback can be reached by this entrypoint, and no wake
/// generation is returned to a caller. The quarantine owner still owns
/// stage creation, DELETE/FULL, fsync, replacement and recovery receipt.
fn bootstrap_fresh_stage(
    connection: Connection,
    clock: &mut impl FnMut() -> String,
    outbox_clock: &mut impl FnMut() -> String,
) -> Result<Connection, Failure> {
    let (connection, wake) = owned(
        connection,
        |transaction| {
            // Check the actual connection inside the same immediate
            // transaction, before any schema statement, never trust a caller
            // bool or an absent version marker.
            if transaction
                .prepare("select 1 from sqlite_schema")?
                .exists([])?
            {
                return Err(StoreError::Invalid("staged_schema_not_empty").into());
            }
            let generation = phases(
                transaction,
                clock,
                outbox_clock,
                |transaction| {
                    if !crate::extension_control_authority_op::bootstrap_fresh_schema(transaction)?
                    {
                        return Err(
                            StoreError::Invalid("staged_extension_schema_incompatible").into()
                        );
                    }
                    Ok(())
                },
                |transaction| Ok(local::fresh(transaction)?),
                MaintenanceProfile::GeneratedFreshStage,
            )?;
            let markers: i64 = transaction.query_row(
                "select count(*) from schema_migrations where version between 2 and 23 or version between 25 and 36",
                [],
                |row| row.get(0),
            )?;
            let total: i64 =
                transaction.query_row("select count(*) from schema_migrations", [], |row| {
                    row.get(0)
                })?;
            let epoch: i64 = transaction.query_row(
                "select epoch from extension_control_authority_epoch where singleton = 1",
                [],
                |row| row.get(0),
            )?;
            if transaction
                .prepare("select 1 from sqlite_sequence limit 1")?
                .exists([])?
            {
                return Err(StoreError::Invalid("staged_schema_sequence_not_empty").into());
            }
            if generation != 0
                || markers != 34
                || total != 34
                || epoch != 0
                || !local::fresh_current(transaction)?
                || !structural::workspace_is_current(transaction)?
            {
                return Err(StoreError::Invalid("staged_schema_incomplete").into());
            }
            for table in [
                "local_cli_grant",
                "local_cli_grant_capability",
                "local_mcp_tool_authority",
                "local_mcp_provider_authority",
                "local_mcp_provider_grant",
                "extension_control_authority_snapshot",
                "extension_control_authority_transition",
                "extension_control_authority_proof",
            ] {
                if transaction
                    .prepare(&format!("select 1 from {table} limit 1"))?
                    .exists([])?
                {
                    return Err(StoreError::Invalid("staged_schema_authority_not_empty").into());
                }
            }
            Ok(generation)
        },
        receipt::set_foreign_keys,
    )?;
    // The isolated stage is never published unless the known committed
    // initialization produced the expected no-delivery generation.
    if wake != Some(0) {
        return Err(Failure::CommittedNeedsReadback(
            rusqlite::Error::InvalidQuery,
        ));
    }
    Ok(connection)
}

/// Only the existing private quarantine-stage owner calls this wrapper.
/// Preserve the generated staging timestamp spelling (millisecond UTC).
/// Raw SQLite errors are never exposed to the quarantine protocol.
pub(super) fn initialize_recovery_stage(connection: Connection) -> std::io::Result<Connection> {
    fn now() -> String {
        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false)
    }
    bootstrap_fresh_stage(connection, &mut now, &mut now).map_err(|failure| {
        let reason = match failure {
            Failure::BeforeStart(error) => {
                drop(error);
                "recovery schema could not start"
            }
            Failure::RolledBack(cause) => {
                discard_cause(cause);
                "recovery schema rolled back"
            }
            Failure::RollbackUncertain { cause, cleanup } => {
                discard_cause(cause);
                drop(cleanup);
                "recovery schema rollback uncertain"
            }
            Failure::CommitUncertain(error) => {
                drop(error);
                "recovery schema commit uncertain"
            }
            Failure::CommittedNeedsReadback(error) => {
                drop(error);
                "recovery schema cleanup uncertain"
            }
        };
        std::io::Error::other(reason)
    })
}

fn discard_cause(cause: Cause) {
    match cause {
        Cause::Store(error) => drop(error),
        #[cfg(test)]
        Cause::Local(error) => drop(error),
    }
}

#[cfg(test)]
#[path = "sqlite_store_complete_schema_engine_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "sqlite_store_complete_schema_recovery_parity_tests.rs"]
mod recovery_parity_tests;

#[cfg(test)]
#[path = "sqlite_store_complete_schema_recovery_stage_tests.rs"]
mod recovery_stage_tests;
