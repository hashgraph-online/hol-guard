use super::*;

use fs2::FileExt;

use crate::guard_store_op_kind::{method_kind, Kind};

fn objects(connection: &Connection) -> Vec<(String, String, Option<String>)> {
    let mut statement = connection
        .prepare("select type, name, sql from sqlite_master order by type, name")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn table_names(connection: &Connection) -> Vec<String> {
    objects(connection)
        .into_iter()
        .filter(|(kind, _, _)| kind == "table")
        .map(|(_, name, _)| name)
        .collect()
}

#[test]
fn the_method_is_a_routed_write() {
    assert!(handles("ensure_native_schema"));
    assert!(!handles("ensure_schema"));
    assert!(matches!(
        method_kind("ensure_native_schema"),
        Some(Kind::Write)
    ));
    assert!(crate::guard_store_state_ops::handles(
        "ensure_native_schema"
    ));
}

#[test]
fn a_fresh_store_gets_every_native_table_and_no_migration_row() {
    let connection = Connection::open_in_memory().unwrap();
    let answer = dispatch(&connection).unwrap();
    assert_eq!(
        answer["steps"],
        json!([
            "browser_sessions",
            "provider_integrations",
            "provider_lookup_queue",
            "provider_quiet",
            "provider_noise",
            "provider_compared"
        ])
    );
    let tables = table_names(&connection);
    for table in [
        "guard_browser_sessions",
        "guard_browser_session_ports",
        "provider_connections",
        "provider_signals",
    ] {
        assert!(tables.iter().any(|name| name == table), "{table}");
    }
    assert!(!tables.iter().any(|name| name == "schema_migrations"));
}

#[test]
fn the_chain_is_idempotent() {
    let connection = Connection::open_in_memory().unwrap();
    dispatch(&connection).unwrap();
    let first = objects(&connection);
    dispatch(&connection).unwrap();
    assert_eq!(objects(&connection), first);
}

#[test]
fn every_step_matches_the_stores_own_step() {
    let chained = Connection::open_in_memory().unwrap();
    dispatch(&chained).unwrap();
    let direct = Connection::open_in_memory().unwrap();
    ensure_browser_session_schema(&direct).unwrap();
    ensure_provider_integration_schema(&direct).unwrap();
    ensure_lookup_queue_schema(&direct).unwrap();
    ensure_provider_quiet_schema(&direct).unwrap();
    ensure_provider_noise_schema(&direct).unwrap();
    assert_eq!(objects(&chained), objects(&direct));
}

#[test]
fn a_foreign_object_fails_the_op_and_names_the_step() {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch("create table guard_browser_sessions (session_digest text primary key);")
        .unwrap();
    let before = objects(&connection);
    let Err(StoreError::Runtime(message)) = dispatch(&connection) else {
        panic!("a foreign table must fail the chain");
    };
    assert!(
        message.starts_with("native_schema_step_failed:browser_sessions:"),
        "{message}"
    );
    assert_eq!(objects(&connection), before);
}

#[test]
fn the_daemon_runner_leaves_a_missing_store_alone() {
    let home = tempfile::tempdir().unwrap();
    let store = home.path().join("guard.db");
    assert!(!ensure_store_file(home.path(), Duration::from_millis(50)));
    assert!(!store.exists());
}

#[test]
fn the_daemon_runner_commits_the_chain_on_an_existing_store() {
    let home = tempfile::tempdir().unwrap();
    let store = home.path().join("guard.db");
    Connection::open(&store)
        .unwrap()
        .execute_batch("create table schema_migrations (version integer primary key);")
        .unwrap();
    assert!(ensure_store_file(home.path(), Duration::from_millis(50)));
    let tables = table_names(&Connection::open(&store).unwrap());
    assert!(tables.iter().any(|name| name == "guard_browser_sessions"));
    assert!(tables.iter().any(|name| name == "provider_connections"));
}

#[test]
fn the_daemon_runner_gives_way_to_a_held_write_lock() {
    let home = tempfile::tempdir().unwrap();
    let store = home.path().join("guard.db");
    let mut holder = Connection::open(&store).unwrap();
    holder
        .execute_batch("create table schema_migrations (version integer primary key);")
        .unwrap();
    let held = holder
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert!(!ensure_store_file(home.path(), Duration::from_millis(50)));
    held.rollback().unwrap();
    let tables = table_names(&Connection::open(&store).unwrap());
    assert!(!tables.iter().any(|name| name == "guard_browser_sessions"));
}

#[test]
fn an_older_shape_of_a_create_if_absent_table_fails_its_step() {
    for (table, step) in [
        (
            "create table quieted_provider_reasons (provider_id text, reason_code text);",
            "provider_quiet",
        ),
        (
            "create table pending_provider_lookups (provider_id text primary key, \
             capability text, subject_digest text, origin text, requested_at_ms integer);",
            "provider_lookup_queue",
        ),
        (
            "create table recent_provider_effects (provider_id text, capability text, \
             subject_digest text, revision integer, effect text, reason_codes text, \
             at_ms integer, allowed_at_ms integer);",
            "provider_noise",
        ),
        (
            "create table compared_provider_answers (provider_id text, capability text, \
             subject_digest text, revision integer, warned integer, guard_stopped integer, \
             at_ms integer);",
            "provider_compared",
        ),
    ] {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(table).unwrap();
        let before = objects(&connection);
        let Err(StoreError::Runtime(message)) = dispatch(&connection) else {
            panic!("{step}: an older table shape must fail the chain");
        };
        assert!(
            message.starts_with(&format!("native_schema_step_failed:{step}:table:")),
            "{message}"
        );
        assert_eq!(objects(&connection), before, "{step}");
    }
}

#[test]
fn the_daemon_runner_waits_out_store_recovery() {
    let home = tempfile::tempdir().unwrap();
    let store = home.path().join("guard.db");
    Connection::open(&store)
        .unwrap()
        .execute_batch("create table schema_migrations (version integer primary key);")
        .unwrap();
    let recovery = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(
            home.path()
                .join(crate::hook_evidence_store_gate::STORAGE_GATE_FILE_NAME),
        )
        .unwrap();
    FileExt::lock_exclusive(&recovery).unwrap();
    assert!(!ensure_store_file(home.path(), Duration::from_millis(50)));
    FileExt::unlock(&recovery).unwrap();
    let tables = table_names(&Connection::open(&store).unwrap());
    assert!(!tables.iter().any(|name| name == "guard_browser_sessions"));
    assert!(ensure_store_file(home.path(), Duration::from_millis(50)));
}
