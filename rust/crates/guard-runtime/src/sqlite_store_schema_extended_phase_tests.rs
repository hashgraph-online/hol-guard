//! Ordered integration test over every implemented schema phase.
//! The original tests deliberately omit extension control and local CLI.
//! Extension bootstrap is additionally exercised in its original position;
//! local CLI validation/rebuild remains absent and prevents current proof.
use rusqlite::Connection;

use crate::guard_store_db::{StoreError, StoreResult};
use crate::sqlite_store_approval_schema as approval;
use crate::sqlite_store_auxiliary_schema as auxiliary;
use crate::sqlite_store_command_activity_schema as activity;
use crate::sqlite_store_general_schema as general;
use crate::sqlite_store_maintenance_schema as maintenance;
use crate::sqlite_store_receipt_schema as receipt;
use crate::sqlite_store_shadow_schema as shadow;
use crate::sqlite_store_workspace_workflow_schema as structural;

const NOW: &str = "2025-01-02T00:00:00+00:00";

fn implemented_phases(
    connection: Connection,
    fail_after_finalize: bool,
) -> StoreResult<(Connection, Option<i64>)> {
    with_extension(connection, fail_after_finalize, false)
}

fn with_extension(
    connection: Connection,
    fail_after_finalize: bool,
    include_extension: bool,
) -> StoreResult<(Connection, Option<i64>)> {
    let initial_changes = connection.total_changes();
    let (connection, generation) =
        receipt::with_schema_transaction(connection, |transaction| -> StoreResult<i64> {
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
            let mut clock = || NOW.to_owned();
            receipt::binding(transaction, &clock())?;
            auxiliary::resume(transaction)?;
            activity::migrate(transaction, &mut clock)?;
            auxiliary::evidence(transaction)?;
            if include_extension {
                let _compatible =
                    crate::extension_control_authority_op::bootstrap_schema(transaction)?;
            }
            // Local CLI authority migration remains unimplemented here.
            structural::bash(transaction, &clock())?;
            structural::workspace_assessment(transaction, &clock())?;
            structural::workspace_fixes(transaction, &clock())?;
            structural::workflow(transaction, &clock())?;
            shadow::migrate(transaction, &clock())?;
            auxiliary::mcp_requests(transaction)?;
            general::cache_indexes(transaction, &mut clock)?;
            general::policy_columns_and_indexes(transaction)?;
            receipt::migrate_receipts(transaction, &mut clock)?;
            approval::migrate_requests(transaction, &mut clock)?;
            approval::outbox(transaction, NOW)?;
            approval::after_outbox(transaction, &mut clock)?;
            receipt::rollups(transaction, &mut clock)?;
            general::attachments_and_device(transaction, &mut clock)?;
            maintenance::migrate(transaction, &mut clock)?;
            general::final_marker(transaction, &mut clock)?;
            approval::reopen_wait_timeout(transaction)?;
            let generation = approval::finalize(transaction)?;
            if fail_after_finalize {
                return Err(StoreError::Invalid("synthetic_bootstrap_failure"));
            }
            Ok(generation)
        })?;
    let changed = connection.total_changes() > initial_changes;
    Ok((connection, changed.then_some(generation)))
}

#[test]
fn implemented_structural_phases_markers_alone_do_not_prove_current_schema() {
    let (connection, wake) =
        implemented_phases(Connection::open_in_memory().unwrap(), false).unwrap();
    assert_eq!(wake, Some(0));
    let versions: Vec<i64> = connection
        .prepare("select version from schema_migrations order by version")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let expected: Vec<i64> = (2..=23).chain(25..=36).collect();
    assert_eq!(versions, expected);
    assert!(structural::workspace_is_current(&connection).unwrap());
    for absent in [
        "local_cli_schema_migration",
        "extension_control_schema_migration",
    ] {
        assert!(!connection
            .prepare("select 1 from sqlite_schema where name=?")
            .unwrap()
            .exists([absent])
            .unwrap());
    }
    let (connection, repeat) = implemented_phases(connection, false).unwrap();
    assert_eq!(repeat, None);
    assert_eq!(
        connection
            .query_row("select count(*) from schema_migrations", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        34
    );
}

#[test]
fn implemented_structural_phases_decline_late_incompatible_shadow_and_rollback() {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
        | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let uri = "file:structural-phases-shadow-rollback?mode=memory&cache=shared";
    let keeper = Connection::open_with_flags(uri, flags).unwrap();
    let connection = Connection::open_with_flags(uri, flags).unwrap();
    keeper
        .execute_batch(
            "create table command_activity_shadow_evaluations(sentinel text);
        insert into command_activity_shadow_evaluations values('historic')",
        )
        .unwrap();
    assert!(implemented_phases(connection, false).is_err());
    let tables: Vec<String> = keeper
        .prepare("select name from sqlite_schema where type='table' order by name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(tables, ["command_activity_shadow_evaluations"]);
    assert_eq!(
        keeper
            .query_row(
                "select sentinel from command_activity_shadow_evaluations",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
        "historic"
    );
}

#[test]
fn extension_bootstrap_in_original_order_does_not_create_cli_marker_or_activate_packs() {
    let (connection, wake) =
        with_extension(Connection::open_in_memory().unwrap(), false, true).unwrap();
    assert_eq!(wake, Some(0));
    assert_eq!(
        connection
            .query_row(
                "select version from extension_control_schema_migration",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        4
    );
    assert_eq!(
        connection
            .query_row(
                "select epoch from extension_control_authority_epoch",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    for absent in [
        "local_cli_schema_migration",
        "extension_command_pack_activation",
    ] {
        assert!(!connection
            .prepare("select 1 from sqlite_schema where name=?")
            .unwrap()
            .exists([absent])
            .unwrap());
    }
    let (_, repeat) = with_extension(connection, false, true).unwrap();
    assert_eq!(repeat, None);
}
