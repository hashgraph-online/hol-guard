use super::*;
use crate::sqlite_store_general_schema as general;
use crate::sqlite_store_receipt_schema::{self as receipt, with_schema_transaction};

fn setup() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    // The production order declares guard_events before workflow triggers.
    // Use the actual predecessor schema, not an incomplete fixture table.
    let (connection, ()) = with_schema_transaction(connection, |transaction| {
        general::before_receipts(transaction)?;
        receipt::base(transaction)?;
        general::after_receipts(transaction)
    })
    .unwrap();
    connection
}

fn versions(connection: &Connection) -> Vec<(i64, String)> {
    connection
        .prepare("select version, applied_at from schema_migrations order by version")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn complete_bash_workspace_workflow_phases_exact_markers_and_prior_index_repair() {
    let connection = setup();
    // Prior installed 3.62 workspace schema has these exact declarations
    // except the two additive verification indexes.
    for statement in sql::WORKSPACE[..sql::WORKSPACE.len() - 1]
        .iter()
        .chain(&sql::FIX[..sql::FIX.len() - 1])
    {
        connection.execute(statement, []).unwrap();
    }
    connection
        .execute_batch("insert into schema_migrations values(33,'prior'),(34,'prior')")
        .unwrap();
    assert!(!workspace_is_current(&connection).unwrap());
    let (connection, ()) = with_schema_transaction(connection, |transaction| {
        bash(transaction, "bash-clock")?;
        workspace_assessment(transaction, "assessment-clock")?;
        workspace_fixes(transaction, "fix-clock")?;
        workflow(transaction, "workflow-clock")
    })
    .unwrap();
    assert!(workspace_is_current(&connection).unwrap());
    assert_eq!(
        versions(&connection),
        [
            (14, "workflow-clock".into()),
            (22, "workflow-clock".into()),
            (30, "bash-clock".into()),
            (31, "bash-clock".into()),
            (32, "bash-clock".into()),
            (33, "prior".into()),
            (34, "prior".into())
        ]
    );
    let old_schema: Vec<(String, String)> = connection
        .prepare("select name,sql from sqlite_schema where sql is not null order by name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let old_versions = versions(&connection);
    let (connection, ()) = with_schema_transaction(connection, |transaction| {
        bash(transaction, "repeat")?;
        workspace_assessment(transaction, "repeat")?;
        workspace_fixes(transaction, "repeat")?;
        workflow(transaction, "repeat")
    })
    .unwrap();
    let new_schema: Vec<(String, String)> = connection
        .prepare("select name,sql from sqlite_schema where sql is not null order by name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(old_schema, new_schema);
    assert_eq!(old_versions, versions(&connection));
}

#[test]
fn bash_shape_and_workspace_case_sensitive_verification_index_fail_closed() {
    let mut connection = setup();
    connection
        .execute("create table guard_bash_operations(operation_id text)", [])
        .unwrap();
    let transaction = connection.transaction().unwrap();
    assert!(bash(&transaction, "now").is_err());
    assert!(versions(&transaction).is_empty());
    transaction.rollback().unwrap();

    let mut connection = setup();
    for statement in sql::WORKSPACE {
        connection.execute(statement, []).unwrap();
    }
    connection
        .execute_batch(
            "drop index workspace_assessment_verify_newest;
         create index workspace_assessment_verify_newest
         on workspace_assessment_runs (codebase_key, worktree_key, finished_at_ms)
         where state in ('Completed', 'partial')",
        )
        .unwrap();
    let transaction = connection.transaction().unwrap();
    assert!(workspace_assessment(&transaction, "now").is_err());
    assert!(versions(&transaction).is_empty());
    transaction.rollback().unwrap();
}

#[test]
fn workflow_retired_index_removed_without_accepting_extra_owned_objects() {
    let mut connection = setup();
    let index = |connection: &Connection| -> (String, String) {
        connection
            .query_row(
                "select tbl_name, sql from sqlite_schema where name='idx_guard_workflow_receipt_event'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    };
    let transaction = connection.transaction().unwrap();
    workflow(&transaction, "first").unwrap();
    transaction.commit().unwrap();
    let canonical = index(&connection);
    assert_eq!(canonical.0, "guard_workflow_capability_receipts");
    // The historical drop runs before the current declaration re-creates the
    // canonical index. Replace it with a wrong index under that exact name.
    // No other unauthorized workflow-owned index is accepted.
    connection
        .execute_batch(
            "create table fixture(value text);
         drop index idx_guard_workflow_receipt_event;
         create index idx_guard_workflow_receipt_event on fixture(value);
         create index idx_guard_workflow_extra on fixture(value)",
        )
        .unwrap();
    let wrong = index(&connection);
    assert_eq!(wrong.0, "fixture");
    assert_ne!(wrong, canonical);
    let transaction = connection.transaction().unwrap();
    assert!(workflow(&transaction, "repeat").is_err());
    transaction.rollback().unwrap();
    assert_eq!(index(&connection), wrong);
    assert!(connection
        .prepare("select 1 from sqlite_schema where name='idx_guard_workflow_extra'")
        .unwrap()
        .exists([])
        .unwrap());
    connection
        .execute("drop index idx_guard_workflow_extra", [])
        .unwrap();
    let transaction = connection.transaction().unwrap();
    workflow(&transaction, "repeat").unwrap();
    transaction.commit().unwrap();
    assert_eq!(index(&connection), canonical);
    assert!(!connection
        .prepare("select 1 from sqlite_schema where name='idx_guard_workflow_extra'")
        .unwrap()
        .exists([])
        .unwrap());
    assert_eq!(
        versions(&connection),
        [(14, "first".into()), (22, "first".into())]
    );
}
