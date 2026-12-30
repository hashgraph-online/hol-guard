use super::*;
use crate::guard_store_db::query_all;

fn fresh() -> Connection {
    let mut db = Connection::open_in_memory().unwrap();
    let transaction = db.transaction().unwrap();
    migrate(&transaction, false).unwrap();
    transaction.commit().unwrap();
    db
}

fn original_v1(db: &Connection) {
    db.execute(sql::MARKER, []).unwrap();
    db.execute(
        "insert into local_cli_schema_migration values (1, 1, ?)",
        [checksum(1)],
    )
    .unwrap();
    db.execute_batch("create table local_cli_observation (
        cli_id text primary key, identity_hash text not null, kind text not null, name text not null,
        interpreter_name text, example_label text not null, observed_count integer not null,
        last_seen_at text not null);
        insert into local_cli_observation values
        ('cli','id','executable','fixture',null,'fixture',1,'2025-01-02')").unwrap();
}

#[test]
fn every_historical_marker_reaches_current_and_keeps_the_original_observation() {
    for version in 1..=VERSION {
        let mut db = Connection::open_in_memory().unwrap();
        original_v1(&db);
        let transaction = db.transaction().unwrap();
        for earlier in 1..version {
            step(&transaction, earlier, false).unwrap();
        }
        migrate(&transaction, false).unwrap();
        transaction.commit().unwrap();
        assert!(current(&db).unwrap(), "v{version}");
        assert_eq!(marker(&db).unwrap(), Some((VERSION, checksum(VERSION))));
        let row = query_all(&db, "select * from local_cli_observation", &[]).unwrap();
        assert_eq!(row.len(), 1);
        assert_eq!(row[0]["name"], "fixture");
        assert_eq!(row[0]["identity_hash"], "id");
        assert_eq!(row[0]["surface"], "cli");
        for column in [
            "remote_origin",
            "declared_sources_json",
            "first_blocked_cause",
            "last_context_at",
        ] {
            assert!(row[0].get(column).unwrap().is_null(), "{column}");
        }
        assert!(
            query_all(&db, "select * from local_cli_grant_capability", &[])
                .unwrap()
                .is_empty()
        );
        assert!(query_all(&db, "select * from local_cli_grant", &[])
            .unwrap()
            .is_empty());
    }
}

#[test]
fn v6_command_grants_preserve_allow_and_gain_review_without_grant_rewrite() {
    let mut db = fresh();
    db.execute_batch("drop table local_cli_command_grant;
        create table local_cli_command_grant (cli_id text not null, command_id text not null,
        state text not null check (state in ('inherit','allow','block')), primary key (cli_id, command_id));
        insert into local_cli_command_grant values ('cli','read','allow')").unwrap();
    record(&db, 6).unwrap();
    let transaction = db.transaction().unwrap();
    migrate(&transaction, false).unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        query_all(&db, "select * from local_cli_command_grant", &[]).unwrap()[0]["state"],
        "allow"
    );
    db.execute(
        "update local_cli_command_grant set state='review' where command_id='read'",
        [],
    )
    .unwrap();
    assert_eq!(
        query_all(&db, "select * from local_cli_command_grant", &[]).unwrap()[0]["state"],
        "review"
    );
}

fn provider_fixture(db: &Connection) {
    // The exact independent Python oracle's ordered rows: input order differs.
    for (slug, hash, full) in [("é", "hash", 1_i64), ("a", "x", 0)] {
        db.execute(
            "insert into local_mcp_provider_action values ('cli','id-é','composio',?,'toolkit','description','{}',?,?,'source',1,'2025-01-02')",
            params![slug, hash, full],
        ).unwrap();
    }
    db.execute(
        "insert into local_mcp_provider_authority values ('cli','id-é','stale-digest')",
        [],
    )
    .unwrap();
    db.execute(
        "insert into local_mcp_provider_authority values ('other','other-id','untouched')",
        [],
    )
    .unwrap();
}

#[test]
fn v9_v10_rebuild_only_historical_authority_rows_with_frozen_python_hashes() {
    let mut db = fresh();
    provider_fixture(&db);
    let raw = r#"{"complete":false,"tools":[{"name":"a","inputSchema":{"a":1,"a":2}},{"name":"b","inputSchema":{"x":NaN}},{"name":"c","inputSchema":{"x":1e400}},{"name":"d","inputSchema":{}}]}"#;
    db.execute(
        "insert into local_mcp_catalog values ('cli','id-é',?,7,'2025-01-02',null)",
        [raw],
    )
    .unwrap();
    db.execute_batch(
        "insert into local_mcp_tool_authority values ('cli','old-id','stale',1,'old');
        insert into local_mcp_tool_authority values ('other','other-id','kept',3,'untouched');
        insert into local_cli_grant values ('cli','id-é','allowed',4,'2025-01-02');
        insert into local_mcp_provider_grant values ('cli','id-é','a','block','2025-01-02')",
    )
    .unwrap();
    let grants = query_all(&db, "select * from local_cli_grant", &[]).unwrap();
    let provider_grants = query_all(&db, "select * from local_mcp_provider_grant", &[]).unwrap();
    record(&db, 9).unwrap();
    let transaction = db.transaction().unwrap();
    migrate(&transaction, false).unwrap();
    transaction.commit().unwrap();
    let rows = query_all(
        &db,
        "select * from local_mcp_provider_authority order by cli_id",
        &[],
    )
    .unwrap();
    assert_eq!(
        rows[0]["digest"],
        "05bd5bc93a7adc56f488e1314739748300c518b2ca5667dc6fc4202817d9ae72"
    );
    assert_eq!(rows[1]["digest"], "untouched");
    let rows = query_all(
        &db,
        "select * from local_mcp_tool_authority order by cli_id,tool_name",
        &[],
    )
    .unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["tool_name"], "a");
    assert_eq!(
        rows[0]["authority_hash"],
        "ace204b10f52f1836eacc85d0666ebbad43c0528e33717fc476a85656c26919d"
    );
    assert_eq!(rows[1]["tool_name"], "d");
    assert_eq!(
        rows[1]["authority_hash"],
        "81be38e4938f330905249821aec32d138975d37fc0ea741213ad82670fa984d2"
    );
    assert_eq!(rows[0]["catalog_revision"], 7);
    assert_eq!(rows[1]["identity_hash"], "id-é");
    assert_eq!(rows[2]["authority_hash"], "untouched");
    assert_eq!(
        query_all(&db, "select * from local_cli_grant", &[]).unwrap(),
        grants
    );
    assert_eq!(
        query_all(&db, "select * from local_mcp_provider_grant", &[]).unwrap(),
        provider_grants
    );
}

#[test]
fn duplicate_and_non_text_catalogs_clear_only_their_old_tool_rows() {
    let mut db = fresh();
    let dup = r#"{"complete":true,"tools":[{"name":"a","inputSchema":{}},{"name":"a","inputSchema":{}}]}"#;
    db.execute(
        "insert into local_mcp_catalog values ('duplicate','id',?,1,'2025-01-02',null)",
        [dup],
    )
    .unwrap();
    db.execute_batch(
        "insert into local_mcp_catalog values ('blob','id',x'ff',1,'2025-01-02',null);
        insert into local_mcp_tool_authority values ('duplicate','old','old',1,'old');
        insert into local_mcp_tool_authority values ('blob','old','old',1,'old');
        insert into local_mcp_tool_authority values ('other','other-id','kept',1,'untouched')",
    )
    .unwrap();
    record(&db, 10).unwrap();
    let transaction = db.transaction().unwrap();
    migrate(&transaction, false).unwrap();
    transaction.commit().unwrap();
    let rows = query_all(&db, "select * from local_mcp_tool_authority", &[]).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["cli_id"], "other");
    assert_eq!(rows[0]["authority_hash"], "untouched");
}

#[test]
fn current_read_is_nonmutating_and_malformed_future_markers_are_distinct() {
    let mut db = fresh();
    let changes = db.total_changes();
    assert!(current(&db).unwrap());
    assert_eq!(db.total_changes(), changes);
    for (version, check, future) in [
        (15, "wrong", true),
        (0, "wrong", false),
        (14, "wrong", false),
    ] {
        db.execute(
            "update local_cli_schema_migration set version=?,checksum=?",
            params![version, check],
        )
        .unwrap();
        assert!(!current(&db).unwrap());
        let transaction = db.transaction().unwrap();
        match migrate(&transaction, false).unwrap_err() {
            LocalCliError::NewerMarker(found) => assert!(future && found == version),
            LocalCliError::UnknownMarker(found) => assert!(!future && found == version),
            error => panic!("unexpected marker failure {error:?}"),
        }
        transaction.rollback().unwrap();
        assert_eq!(marker(&db).unwrap(), Some((version, check.into())));
    }
    db.execute("update local_cli_schema_migration set checksum=x'ff'", [])
        .unwrap();
    let transaction = db.transaction().unwrap();
    assert!(matches!(
        migrate(&transaction, false),
        Err(LocalCliError::MalformedMarker)
    ));
    transaction.rollback().unwrap();
    db.execute(
        "update local_cli_schema_migration set checksum=cast(x'ff' as text)",
        [],
    )
    .unwrap();
    let transaction = db.transaction().unwrap();
    assert!(matches!(
        migrate(&transaction, false),
        Err(LocalCliError::Store(StoreError::Sqlite(_)))
    ));
    transaction.rollback().unwrap();
}

#[test]
fn unrepresentable_provider_row_rolls_back_digest_and_marker() {
    let mut db = fresh();
    provider_fixture(&db);
    db.execute(
        "update local_mcp_provider_action set authority_hash=x'ff' where tool_slug='a'",
        [],
    )
    .unwrap();
    record(&db, 9).unwrap();
    let transaction = db.transaction().unwrap();
    assert!(matches!(
        migrate(&transaction, false),
        Err(LocalCliError::Store(StoreError::Invalid(_)))
    ));
    transaction.rollback().unwrap();
    assert_eq!(marker(&db).unwrap(), Some((9, checksum(9))));
    assert_eq!(
        db.query_row(
            "select digest from local_mcp_provider_authority where cli_id='cli'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "stale-digest"
    );
}

#[test]
fn fresh_current_requires_the_single_exact_typed_marker() {
    let db = Connection::open_in_memory().unwrap();
    assert!(!fresh_current(&db).unwrap());
    db.execute(sql::MARKER, []).unwrap();
    assert!(!fresh_current(&db).unwrap());
    db.execute(
        "insert into local_cli_schema_migration values (1, 14, ?)",
        [checksum(14)],
    )
    .unwrap();
    assert!(fresh_current(&db).unwrap());
    db.execute(
        "update local_cli_schema_migration set checksum=cast(x'ff' as text)",
        [],
    )
    .unwrap();
    assert!(!fresh_current(&db).unwrap());
    db.execute(
        "update local_cli_schema_migration set checksum=?",
        [checksum(13)],
    )
    .unwrap();
    assert!(!fresh_current(&db).unwrap());
    db.execute(
        "update local_cli_schema_migration set checksum=?, version=13",
        [checksum(14)],
    )
    .unwrap();
    assert!(!fresh_current(&db).unwrap());
}
