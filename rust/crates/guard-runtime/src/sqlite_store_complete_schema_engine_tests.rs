use super::*;
use crate::guard_store_db::query_all;
use rusqlite::OpenFlags;

const NOW: &str = "2025-01-02T00:00:00+00:00";

fn clock() -> String {
    NOW.to_owned()
}

fn shared(uri: &str) -> (Connection, Connection) {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_URI;
    (
        Connection::open_with_flags(uri, flags).unwrap(),
        Connection::open_with_flags(uri, flags).unwrap(),
    )
}

#[test]
fn complete_ordered_engine_fresh_and_repeat_preserve_connection_mode_and_current_markers() {
    for enabled in [false, true] {
        let db = Connection::open_in_memory().unwrap();
        receipt::set_foreign_keys(&db, enabled).unwrap();
        let (db, wake) = bootstrap(db, &mut clock, &mut clock, false).unwrap();
        assert_eq!(wake, Some(0));
        assert_eq!(receipt::foreign_keys(&db).unwrap(), enabled);
        assert!(db.is_autocommit());
        let versions = db
            .prepare("select version from schema_migrations order by version")
            .unwrap()
            .query_map([], |row| row.get::<_, i64>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(versions, (2..=23).chain(25..=36).collect::<Vec<_>>());
        assert!(structural::workspace_is_current(&db).unwrap());
        assert!(local::current(&db).unwrap());
        assert_eq!(
            db.query_row(
                "select version from extension_control_schema_migration",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            4
        );
        assert_eq!(
            db.query_row(
                "select epoch from extension_control_authority_epoch",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert!(query_all(&db, "select * from local_cli_grant", &[])
            .unwrap()
            .is_empty());
        assert!(
            query_all(&db, "select * from local_cli_grant_capability", &[])
                .unwrap()
                .is_empty()
        );
        let (db, repeat) = bootstrap(db, &mut clock, &mut clock, false).unwrap();
        assert_eq!(repeat, None);
        assert_eq!(receipt::foreign_keys(&db).unwrap(), enabled);
        assert!(local::current(&db).unwrap());
    }
}

#[test]
fn full_engine_refuses_unknown_cli_marker_and_rolls_back_all_predecessor_phases() {
    let (keeper, db) = shared("file:complete-schema-local-marker?mode=memory&cache=shared");
    keeper.execute_batch("create table local_cli_schema_migration(singleton integer primary key,version integer,checksum text);
        insert into local_cli_schema_migration values(1,15,'future')").unwrap();
    match bootstrap(db, &mut clock, &mut clock, false) {
        Err(Failure::RolledBack(Cause::Local(local::LocalCliError::NewerMarker(15)))) => {}
        other => panic!("unexpected full engine outcome {other:?}"),
    }
    let names = keeper
        .prepare("select name from sqlite_schema where type='table' order by name")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(names, ["local_cli_schema_migration"]);
    assert_eq!(
        keeper
            .query_row(
                "select checksum from local_cli_schema_migration",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
        "future"
    );
}

#[test]
fn successful_commit_with_failed_cleanup_is_not_rollback_or_replay() {
    let (keeper, db) = shared("file:complete-schema-postcommit?mode=memory&cache=shared");
    receipt::set_foreign_keys(&db, true).unwrap();
    let result = owned(
        db,
        |transaction| {
            transaction.execute_batch(
                "create table owned_commit(marker integer); insert into owned_commit values(7)",
            )?;
            Ok(0)
        },
        |_, _| Err(rusqlite::Error::InvalidQuery),
    );
    assert!(matches!(
        result,
        Err(Failure::CommittedNeedsReadback(
            rusqlite::Error::InvalidQuery
        ))
    ));
    assert_eq!(
        keeper
            .query_row("select marker from owned_commit", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        7
    );
}

#[test]
fn failure_taxonomy_never_returns_connection_or_false_retry_after_uncertain_cleanup() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("begin").unwrap();
    assert!(matches!(
        owned(db, |_| panic!("already active"), receipt::set_foreign_keys),
        Err(Failure::BeforeStart(rusqlite::Error::InvalidQuery))
    ));
    let (keeper, db) = shared("file:complete-schema-rollback?mode=memory&cache=shared");
    let result = owned(
        db,
        |transaction| {
            transaction.execute("create table rollback_marker(value integer)", [])?;
            Err(StoreError::Invalid("fixture_late_failure").into())
        },
        receipt::set_foreign_keys,
    );
    assert!(matches!(
        result,
        Err(Failure::RolledBack(Cause::Store(StoreError::Invalid(
            "fixture_late_failure"
        ))))
    ));
    assert!(!keeper
        .prepare("select 1 from sqlite_schema where name='rollback_marker'")
        .unwrap()
        .exists([])
        .unwrap());
    // Synthetic transaction loss: exercising the error taxonomy, never
    // claiming the original real commit or rollback actually succeeded.
    let db = Connection::open_in_memory().unwrap();
    let result = owned(
        db,
        |transaction| {
            transaction.execute_batch("rollback")?;
            Err(StoreError::Invalid("fixture_lost_transaction").into())
        },
        receipt::set_foreign_keys,
    );
    match result {
        Err(Failure::RollbackUncertain {
            cause: Cause::Store(StoreError::Invalid("fixture_lost_transaction")),
            cleanup,
        }) => {
            assert!(cleanup.sqlite_error_code().is_some());
        }
        other => panic!("unexpected rollback classification {other:?}"),
    }
    let db = Connection::open_in_memory().unwrap();
    let result = owned(
        db,
        |transaction| {
            transaction.execute_batch("rollback")?;
            Ok(0)
        },
        receipt::set_foreign_keys,
    );
    match result {
        Err(Failure::CommitUncertain(error)) => assert!(error.sqlite_error_code().is_some()),
        other => panic!("unexpected commit classification {other:?}"),
    }
}

#[test]
fn v14_regroup_runs_in_original_global_phase_and_never_rewrites_the_review_or_grant() {
    let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    for readiness in [false, true] {
        let (db, _) = bootstrap(
            Connection::open_in_memory().unwrap(),
            &mut clock,
            &mut clock,
            false,
        )
        .unwrap();
        db.execute(
            "update local_cli_schema_migration set version=13,checksum=?",
            [local::checksum(13)],
        )
        .unwrap();
        db.execute("insert into local_cli_observation (cli_id,identity_hash,kind,name,example_label,observed_count,last_seen_at,surface)
            values ('cli',?,'executable','lanectl','lanectl',1,'2025-01-02','cli')", [hash]).unwrap();
        db.execute("insert into approval_requests (
            request_id,harness,artifact_id,artifact_name,artifact_type,artifact_hash,policy_action,recommended_scope,
            changed_fields_json,source_scope,config_path,workspace,queue_group_id,risk_summary,raw_command_text,
            review_command,approval_url,status,created_at)
            values ('r','codex','a','a','artifact','h','review','session','[]','local','fixture','/work','old',
            'HOL Guard requires review because this command could not be confirmed read-only.',
            'lanectl status','fixture','fixture','pending','2025-01-02')", []).unwrap();
        let before = query_all(&db, "select * from approval_requests", &[]).unwrap();
        let (db, _) = bootstrap(db, &mut clock, &mut clock, readiness).unwrap();
        let expected = if readiness {
            crate::connector_setup::queue_group_id(hash, "/work", "lanectl status")
        } else {
            "old".to_owned()
        };
        let mut before = before;
        before[0].insert(
            "queue_group_id".to_owned(),
            serde_json::Value::String(expected),
        );
        assert_eq!(
            query_all(&db, "select * from approval_requests", &[]).unwrap(),
            before
        );
        assert!(local::current(&db).unwrap());
        assert!(query_all(&db, "select * from local_cli_grant", &[])
            .unwrap()
            .is_empty());
    }
}
