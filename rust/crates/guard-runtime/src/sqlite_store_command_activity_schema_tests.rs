use super::*;
use crate::sqlite_store_receipt_schema::with_schema_transaction;

const NOW: &str = "2025-01-02T00:00:00+00:00";

fn marker_table(connection: &Connection) {
    connection
        .execute_batch(
            "create table schema_migrations(version integer primary key,applied_at text not null)",
        )
        .unwrap();
}

fn versions(connection: &Connection) -> Vec<(i64, String)> {
    connection
        .prepare("select version,applied_at from schema_migrations order by version")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn run(connection: Connection) -> StoreResult<(Connection, ())> {
    with_schema_transaction(connection, |transaction| {
        migrate(transaction, &mut || NOW.to_owned())
    })
}

fn paired(name: &str) -> (Connection, Connection) {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
        | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let uri = format!("file:{name}?mode=memory&cache=shared");
    (
        Connection::open_with_flags(&uri, flags).unwrap(),
        Connection::open_with_flags(&uri, flags).unwrap(),
    )
}

fn activity(connection: &Connection, id: &str) {
    connection.execute(
        "insert into command_activity(activity_id,occurred_at,harness,hook_phase,execution_status,
           proof_level,match_count,prompted,approval_reuse_status,receipt_link_status,
           evaluation_latency_bucket,persistence_latency_bucket,schema_version)
         values(?,?,'codex','pre','completed','review',0,0,'none','none','unknown','unknown','v1')",
        rusqlite::params![id,NOW],
    ).unwrap();
}

#[test]
fn fresh_all_five_phases_exact_clock_markers_and_seed_rows() {
    let connection = Connection::open_in_memory().unwrap();
    marker_table(&connection);
    connection
        .pragma_update(None, "foreign_keys", true)
        .unwrap();
    let (connection, ()) = with_schema_transaction(connection, |transaction| {
        let mut times = ["main", "health", "maintenance", "api", "display"].into_iter();
        migrate(transaction, &mut || times.next().unwrap().to_owned())
    })
    .unwrap();
    assert_eq!(
        versions(&connection),
        [
            (10, "main".to_owned()),
            (11, "health".to_owned()),
            (12, "maintenance".to_owned()),
            (13, "api".to_owned()),
            (19, "health".to_owned()),
            (27, "display".to_owned()),
        ]
    );
    assert!(connection
        .pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
        .unwrap());
    let health:(i64,i64,Option<String>,String)=connection.query_row(
        "select dropped_event_count,persistence_error_count,last_error_code,schema_version from command_activity_health",
        [],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).unwrap();
    assert_eq!(health, (0, 0, None, "1.0.0".to_owned()));
    let active:(i64,i64,i64)=connection.query_row(
        "select command_error_active,shadow_error_active,maintenance_error_active from command_activity_health_active",
        [],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).unwrap();
    assert_eq!(active, (0, 0, 0));
    let seeded:(i64,i64,String)=connection.query_row(
        "select rollup_backfill_complete,last_backfilled_rows,schema_version from command_activity_maintenance",
        [],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).unwrap();
    assert_eq!(
        seeded,
        (0, 0, "guard.command-activity-maintenance.v1".to_owned())
    );
    let declared:i64=connection.query_row(
        "select count(*) from sqlite_schema where name like '%command_activity%' and name not like 'sqlite_%'",
        [],|row|row.get(0),
    ).unwrap();
    assert_eq!(declared, 49);
    let (connection, ()) = run(connection).unwrap();
    assert_eq!(versions(&connection)[0], (10, "main".to_owned()));
}

#[test]
fn prior_health_active_seed_and_retention_cursor_preserve_existing_progress() {
    let connection = Connection::open_in_memory().unwrap();
    marker_table(&connection);
    execute(&connection, base_sql::MAIN).unwrap();
    connection.execute(other_sql::HEALTH, []).unwrap();
    connection
        .execute(
            "insert into command_activity_health values (1,7,9,'historic-error','earlier','1.0.0')",
            [],
        )
        .unwrap();
    connection
        .execute(
            "insert into schema_migrations values (11,'historic-health')",
            [],
        )
        .unwrap();
    execute(&connection, other_sql::MAINTENANCE).unwrap();
    connection
        .execute(
            other_sql::MAINTENANCE_SEED,
            [other_sql::MAINTENANCE_VERSION],
        )
        .unwrap();
    connection
        .execute_batch(
            "update command_activity_maintenance set rollup_backfill_complete=1,
         rollup_backfill_cursor_occurred_at='old-time',rollup_backfill_cursor_activity_id='old-id',
         last_backfilled_rows=20,last_detail_rows_deleted=10;",
        )
        .unwrap();
    let (connection, ()) = run(connection).unwrap();
    let health:(i64,i64,String)=connection.query_row(
        "select dropped_event_count,persistence_error_count,last_error_code from command_activity_health",
        [],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).unwrap();
    assert_eq!(health, (7, 9, "historic-error".to_owned()));
    let active:(i64,i64,i64)=connection.query_row(
        "select command_error_active,shadow_error_active,maintenance_error_active from command_activity_health_active",
        [],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).unwrap();
    assert_eq!(active, (1, 1, 1));
    let cursor: (i64, String, String, i64, i64) = connection
        .query_row(
            "select rollup_backfill_complete,rollup_backfill_cursor_occurred_at,
         rollup_backfill_cursor_activity_id,last_backfilled_rows,last_detail_rows_deleted
         from command_activity_maintenance",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        cursor,
        (1, "old-time".to_owned(), "old-id".to_owned(), 20, 10)
    );
    assert_eq!(versions(&connection)[1], (11, "historic-health".to_owned()));
    connection
        .execute_batch("update command_activity_health_active set command_error_active=0")
        .unwrap();
    let (connection, ()) = run(connection).unwrap();
    let active: i64 = connection
        .query_row(
            "select command_error_active from command_activity_health_active",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(active, 0);
}

#[test]
fn exact_declared_partial_index_and_late_display_trigger_fail_closed() {
    for bad in ["index", "display"] {
        let (keeper, connection) = paired(&format!("command-schema-{bad}"));
        marker_table(&connection);
        if bad == "index" {
            execute(&connection, base_sql::MAIN).unwrap();
            connection
                .execute_batch(
                    "drop index idx_command_activity_request_correlation_unique;
                 create unique index idx_command_activity_request_correlation_unique
                 on command_activity_correlations(harness,key_id,digest)",
                )
                .unwrap();
        } else {
            execute(&connection, base_sql::MAIN).unwrap();
            execute(&connection, other_sql::DISPLAY).unwrap();
            connection
                .execute_batch(
                    "drop trigger trg_command_activity_invocation_immutable;
                 create trigger trg_command_activity_invocation_immutable
                 before update on command_activity_invocation begin select 1; end",
                )
                .unwrap();
        }
        let result = run(connection);
        let expected = if bad == "index" {
            "incompatible command activity index: idx_command_activity_request_correlation_unique"
        } else {
            "incompatible command activity display schema object: trg_command_activity_invocation_immutable"
        };
        assert!(matches!(result,Err(StoreError::Runtime(message)) if message==expected));
        assert!(versions(&keeper).is_empty());
        assert!(!keeper
            .prepare("select 1 from sqlite_schema where name='command_activity_health'")
            .unwrap()
            .exists([])
            .unwrap());
    }
}

#[test]
fn domain_savepoint_preserves_prior_phase_and_rejects_bad_health_marker() {
    let mut connection = Connection::open_in_memory().unwrap();
    marker_table(&connection);
    connection.execute(other_sql::HEALTH, []).unwrap();
    connection
        .execute(
            "insert into command_activity_health values(1,1,2,null,null,'unknown')",
            [],
        )
        .unwrap();
    let transaction = connection.transaction().unwrap();
    main(&transaction, NOW).unwrap();
    assert!(
        matches!(health(&transaction,NOW),Err(StoreError::Runtime(message)) if message=="incompatible command_activity_health singleton")
    );
    assert_eq!(versions(&transaction), [(10, NOW.to_owned())]);
    assert!(!transaction
        .prepare("select 1 from sqlite_schema where name='command_activity_health_active'")
        .unwrap()
        .exists([])
        .unwrap());
    transaction.rollback().unwrap();
    assert!(versions(&connection).is_empty());
    assert_eq!(
        connection
            .query_row(
                "select schema_version from command_activity_health",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
        "unknown"
    );
}

#[test]
fn unchanged_triggers_enforce_local_invocation_and_bounded_invalidation() {
    let connection = Connection::open_in_memory().unwrap();
    marker_table(&connection);
    connection
        .pragma_update(None, "foreign_keys", false)
        .unwrap();
    let (connection, ()) = run(connection).unwrap();
    assert!(!connection
        .pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
        .unwrap());
    assert!(connection
        .execute(
            "insert into command_activity_invocation values('missing','synthetic')",
            []
        )
        .is_err());
    activity(&connection, "activity");
    connection
        .execute(
            "insert into command_activity_invocation values('activity','synthetic')",
            [],
        )
        .unwrap();
    assert!(connection
        .execute(
            "update command_activity_invocation set invocation_preview='changed'",
            []
        )
        .is_err());
    activity(&connection, "long");
    assert!(connection
        .execute(
            "insert into command_activity_invocation values('long',printf('%.*c',4097,'x'))",
            []
        )
        .is_err());
    assert_eq!(
        connection
            .query_row(
                "select count(*) from command_activity_rollup_pending",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    connection
        .execute_batch(
            "with recursive n(i) as(select 1 union all select i+1 from n where i<10001)
         insert into command_activity_invalidations(activity_id) select 'prior' from n;",
        )
        .unwrap();
    activity(&connection, "new");
    assert_eq!(
        connection
            .query_row(
                "select count(*) from command_activity_invalidations",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        10000
    );
}
