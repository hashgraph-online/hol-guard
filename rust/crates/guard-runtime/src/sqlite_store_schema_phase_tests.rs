//! Actual ordered schema-domain transaction integration, not a complete initializer.
//! The missing domains still own other schema tables, locks and authority.
//! This test uses only synthetic prerequisites and actual native phases.

use rusqlite::Connection;

use crate::guard_store_db::{StoreError, StoreResult};
use crate::sqlite_store_approval_schema as approval;
use crate::sqlite_store_auxiliary_schema as auxiliary;
use crate::sqlite_store_command_activity_schema as command_activity;
use crate::sqlite_store_maintenance_schema as maintenance;
use crate::sqlite_store_receipt_schema as receipt;

const NOW: &str = "2025-01-02T00:00:00+00:00";

/// The ordered existing native phases share one owned typed transaction.
/// The caller can use the wake generation only after successful commit and
/// actual total_changes changed, matching the old host notification rule.
fn three_domains(
    connection: Connection,
    fail_after_phases: bool,
) -> StoreResult<(Connection, Option<i64>)> {
    ordered_domains(connection, fail_after_phases, false)
}

fn ordered_domains(
    connection: Connection,
    fail_after_phases: bool,
    include_command_activity: bool,
) -> StoreResult<(Connection, Option<i64>)> {
    ordered_with_auxiliary(
        connection,
        fail_after_phases,
        include_command_activity,
        false,
    )
}

fn ordered_with_auxiliary(
    connection: Connection,
    fail_after_phases: bool,
    include_command_activity: bool,
    include_auxiliary: bool,
) -> StoreResult<(Connection, Option<i64>)> {
    let initial_changes = connection.total_changes();
    let (connection, generation) = receipt::with_schema_transaction(
        connection,
        |transaction| -> StoreResult<i64> {
            approval::preflight(transaction)?;
            receipt::base(transaction)?;
            // Synthetic prerequisite declarations from the domains not yet ported.
            transaction.execute_batch(
            "create table if not exists schema_migrations(version integer primary key,applied_at text not null);
             create table if not exists sync_state(state_key text primary key,payload_json text not null,updated_at text not null);
             create table if not exists policy_decisions(harness text,artifact_id text,scope text,source text);"
        )?;
            if include_auxiliary {
                auxiliary::resume_base(transaction)?;
            }
            approval::base(transaction)?;
            receipt::native_base(transaction)?;
            let mut clock = || NOW.to_owned();
            receipt::binding(transaction, &clock())?;
            // Original order: resume upgrades, five command activity phases,
            // evidence, intervening authority/CLI/bash/workspace/workflow/shadow,
            // then the MCP request schema before the historical marker4.
            if include_auxiliary {
                auxiliary::resume(transaction)?;
            }
            if include_command_activity {
                command_activity::migrate(transaction, &mut clock)?;
            }
            if include_auxiliary {
                auxiliary::evidence(transaction)?;
                auxiliary::mcp_requests(transaction)?;
            }
            receipt::migrate_receipts(transaction, &mut clock)?;
            approval::migrate_requests(transaction, &mut clock)?;
            approval::outbox(transaction, NOW)?;
            approval::after_outbox(transaction, &mut clock)?;
            receipt::rollups(transaction, &mut clock)?;
            maintenance::migrate(transaction, &mut clock)?;
            approval::reopen_wait_timeout(transaction)?;
            let generation = approval::finalize(transaction)?;
            if fail_after_phases {
                return Err(StoreError::Invalid("synthetic_bootstrap_failure"));
            }
            Ok(generation)
        },
    )?;
    let changed = connection.total_changes() > initial_changes;
    Ok((connection, changed.then_some(generation)))
}

#[test]
fn complete_three_domain_sequence_commits_once_and_reports_only_changed_wake() {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .pragma_update(None, "foreign_keys", true)
        .unwrap();
    let (connection, wake) = three_domains(connection, false).unwrap();
    assert_eq!(wake, Some(0));
    assert!(connection
        .pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
        .unwrap());
    let versions: Vec<i64> = connection
        .prepare("select version from schema_migrations order by version")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        versions,
        [3, 5, 6, 9, 16, 20, 21, 23, 25, 26, 28, 29, 35, 36]
    );
    let (connection, repeat) = three_domains(connection, false).unwrap();
    assert_eq!(repeat, None);
    assert!(connection
        .pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
        .unwrap());
}

#[test]
fn typed_failure_after_all_phases_drops_connection_and_rolls_back_every_domain() {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
        | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let uri = "file:three-domain-typed-rollback?mode=memory&cache=shared";
    let keeper = Connection::open_with_flags(uri, flags).unwrap();
    let connection = Connection::open_with_flags(uri, flags).unwrap();
    keeper
        .execute_batch("create table sentinel(value text);insert into sentinel values('historic')")
        .unwrap();
    connection
        .pragma_update(None, "foreign_keys", true)
        .unwrap();
    let result = three_domains(connection, true);
    assert!(matches!(
        result,
        Err(StoreError::Invalid("synthetic_bootstrap_failure"))
    ));
    let tables: Vec<String> = keeper
        .prepare("select name from sqlite_schema where type='table' order by name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tables, ["sentinel"]);
    assert_eq!(
        keeper
            .query_row("select value from sentinel", [], |row| row
                .get::<_, String>(0))
            .unwrap(),
        "historic"
    );
    let (keeper, wake) = three_domains(keeper, false).unwrap();
    assert_eq!(wake, Some(0));
    assert_eq!(
        keeper
            .query_row("select value from sentinel", [], |row| row
                .get::<_, String>(0))
            .unwrap(),
        "historic"
    );
}

#[test]
fn four_domains_preserve_ordered_command_activity_markers_and_atomic_wake() {
    let connection = Connection::open_in_memory().unwrap();
    let (connection, wake) = ordered_domains(connection, false, true).unwrap();
    assert_eq!(wake, Some(0));
    let versions: Vec<i64> = connection
        .prepare("select version from schema_migrations order by version")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        versions,
        [3, 5, 6, 9, 10, 11, 12, 13, 16, 19, 20, 21, 23, 25, 26, 27, 28, 29, 35, 36]
    );
    let (connection, wake) = ordered_domains(connection, false, true).unwrap();
    assert_eq!(wake, None);
    assert_eq!(
        connection
            .query_row("select count(*) from command_activity_health", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
}

#[test]
fn four_domain_late_typed_failure_rolls_back_command_activity_savepoints_too() {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
        | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let uri = "file:four-domain-typed-rollback?mode=memory&cache=shared";
    let keeper = Connection::open_with_flags(uri, flags).unwrap();
    let connection = Connection::open_with_flags(uri, flags).unwrap();
    keeper
        .execute_batch("create table sentinel(value text);insert into sentinel values('historic')")
        .unwrap();
    assert!(matches!(
        ordered_domains(connection, true, true),
        Err(StoreError::Invalid("synthetic_bootstrap_failure"))
    ));
    let tables: Vec<String> = keeper
        .prepare("select name from sqlite_schema where type='table' order by name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tables, ["sentinel"]);
    let (keeper, wake) = ordered_domains(keeper, false, true).unwrap();
    assert_eq!(wake, Some(0));
    assert_eq!(
        keeper
            .query_row("select value from sentinel", [], |row| row
                .get::<_, String>(0))
            .unwrap(),
        "historic"
    );
}

#[test]
fn auxiliary_phases_in_same_transaction_preserve_marker_set_and_wake() {
    let connection = Connection::open_in_memory().unwrap();
    let (connection, wake) = ordered_with_auxiliary(connection, false, true, true).unwrap();
    assert_eq!(wake, Some(0));
    for name in [
        "guard_request_resumes",
        "guard_continuation_claims",
        "guard_continuation_effects",
        "guard_evidence",
        "mcp_policy_requests",
    ] {
        assert!(connection
            .prepare("select 1 from sqlite_schema where type='table' and name=?")
            .unwrap()
            .exists([name])
            .unwrap());
    }
    let versions: Vec<i64> = connection
        .prepare("select version from schema_migrations order by version")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        versions,
        [3, 5, 6, 9, 10, 11, 12, 13, 16, 19, 20, 21, 23, 25, 26, 27, 28, 29, 35, 36]
    );
    let (connection, wake) = ordered_with_auxiliary(connection, false, true, true).unwrap();
    assert_eq!(wake, None);
    assert_eq!(
        connection
            .query_row("select count(*) from guard_evidence", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn auxiliary_late_failure_rolls_back_all_preceding_domains() {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
        | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let uri = "file:auxiliary-full-ordered-rollback?mode=memory&cache=shared";
    let keeper = Connection::open_with_flags(uri, flags).unwrap();
    let connection = Connection::open_with_flags(uri, flags).unwrap();
    keeper.execute_batch("create table mcp_policy_requests(request_id text primary key);insert into mcp_policy_requests values('historic')").unwrap();
    assert!(ordered_with_auxiliary(connection, false, true, true).is_err());
    let tables: Vec<String> = keeper
        .prepare("select name from sqlite_schema where type='table' order by name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tables, ["mcp_policy_requests"]);
    assert_eq!(
        keeper
            .query_row("select request_id from mcp_policy_requests", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
        "historic"
    );
}
