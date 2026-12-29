use super::*;
use crate::sqlite_store_command_activity_schema as activity;
use crate::sqlite_store_receipt_schema::with_schema_transaction;

const NOW: &str = "2025-01-02T00:00:00+00:00";

fn setup() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute(
            "create table schema_migrations(version integer primary key,applied_at text not null)",
            [],
        )
        .unwrap();
    let (connection, ()) = with_schema_transaction(connection, |transaction| {
        activity::migrate(transaction, &mut || NOW.into())
    })
    .unwrap();
    connection.execute(
        "insert into command_activity(activity_id,occurred_at,harness,hook_phase,execution_status,
           proof_level,match_count,prompted,approval_reuse_status,receipt_link_status,
           evaluation_latency_bucket,persistence_latency_bucket,schema_version)
         values('old',?,'codex','pre','completed','review',0,0,'none','none','unknown','unknown','v1')",
        [NOW],
    ).unwrap();
    connection
}

fn seed(connection: &Connection, statements: &[&str]) {
    execute(connection, statements).unwrap();
    connection.execute(
        "insert into command_activity_shadow_evaluations(
           activity_id, occurred_at, authoritative_action, current_action, current_disposition,
           proposed_action, proposed_disposition, comparison, proposal_version,
           evaluator_schema_version, control_generation, sample_basis_points, schema_version)
         values('old',?,'review','review','review','block','block','strengthened','proposal.v1','1.0.0',1,100,'guard.command-shadow.v1')",
        [NOW],
    ).unwrap();
    connection
        .execute_batch(
            "insert into command_activity_shadow_cohorts values('old',0,'baseline');
        insert into command_activity_shadow_cohorts values('old',1,'cdx-061-contained-checks')",
        )
        .unwrap();
    connection
        .execute("insert into schema_migrations values (15,'prior')", [])
        .unwrap();
}

fn stored(connection: &Connection) -> (Vec<String>, Vec<(i64, String)>) {
    let row = connection.query_row(
        "select activity_id, occurred_at, authoritative_action, current_action, current_disposition,
         proposed_action, proposed_disposition, comparison, proposal_version, evaluator_schema_version,
         cast(control_generation as text), cast(sample_basis_points as text), schema_version from command_activity_shadow_evaluations",
        [], |row| (0..13).map(|i| row.get::<_,String>(i)).collect()
    ).unwrap();
    let cohorts = connection
        .prepare("select ordinal,cohort from command_activity_shadow_cohorts order by ordinal")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    (row, cohorts)
}

#[test]
fn each_historical_shadow_profile_preserves_all_values_and_markers() {
    for profile in [sql::LEGACY, sql::PREVIOUS, sql::INITIAL, sql::CURRENT] {
        let connection = setup();
        seed(&connection, profile);
        let original = stored(&connection);
        let (connection, ()) =
            with_schema_transaction(connection, |transaction| migrate(transaction, NOW)).unwrap();
        assert_eq!(stored(&connection), original);
        assert_eq!(
            connection
                .query_row(
                    "select applied_at from schema_migrations where version=15",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
            "prior"
        );
        assert_eq!(
            connection
                .query_row(
                    "select count(*) from schema_migrations where version in (15,17,18)",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            3
        );
        assert!(connection
            .execute(
                "update command_activity_shadow_evaluations set comparison='lowered'",
                []
            )
            .is_err());
        let (connection, ()) =
            with_schema_transaction(connection, |transaction| migrate(transaction, "repeat"))
                .unwrap();
        assert_eq!(stored(&connection), original);
    }
}

#[test]
fn fresh_shadow_and_external_dependencies_preserve_refusal() {
    for dependency in [
        "create table external_ref(val text references command_activity_shadow_evaluations(activity_id))",
        "create view external_view as select activity_id from command_activity_shadow_evaluations",
        "create trigger external_trigger after insert on command_activity begin select activity_id from command_activity_shadow_evaluations; end",
        "create index extra_shadow_index on command_activity_shadow_evaluations(occurred_at)",
    ] {
        let mut connection = setup();
        seed(&connection,sql::LEGACY);
        connection.execute(dependency, []).unwrap();
        let transaction = connection.transaction().unwrap();
        assert!(migrate(&transaction,NOW).is_err());
        transaction.rollback().unwrap();
        assert_eq!(stored(&connection).1.len(),2);
        assert!(!connection.prepare("select 1 from schema_migrations where version=18").unwrap().exists([]).unwrap());
    }
    let connection = setup();
    let (connection, ()) =
        with_schema_transaction(connection, |transaction| migrate(transaction, NOW)).unwrap();
    assert_eq!(
        connection
            .query_row(
                "select count(*) from command_activity_shadow_evaluations",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        connection
            .query_row(
                "select count(*) from schema_migrations where version in (15,17,18)",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        3
    );
    for name in [EVALUATIONS, COHORTS] {
        assert!(!owned_identifier(&format!("prefix_{name}")));
        assert!(!owned_identifier(&format!("{name}_suffix")));
        assert!(owned_identifier(&format!("select from \"{name}\"")));
    }
}

#[test]
fn fresh_shadow_never_rewrites_an_existing_current_or_legacy_profile() {
    for profile in [sql::CURRENT, sql::LEGACY] {
        let connection = setup();
        seed(&connection, profile);
        let original = stored(&connection);
        let (connection, ()) =
            with_schema_transaction::<_, StoreError>(connection, |transaction| {
                assert!(migrate_fresh(transaction, NOW).is_err());
                Ok(())
            })
            .unwrap();
        assert_eq!(stored(&connection), original);
        assert_eq!(
            connection
                .query_row(
                    "select applied_at from schema_migrations where version=15",
                    [],
                    |row| row.get::<_, String>(0)
                )
                .unwrap(),
            "prior"
        );
    }
}
