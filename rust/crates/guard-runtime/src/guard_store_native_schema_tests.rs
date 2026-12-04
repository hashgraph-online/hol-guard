use super::*;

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
            "provider_noise"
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
    assert!(!ensure_store_file(&store, Duration::from_millis(50)));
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
    assert!(ensure_store_file(&store, Duration::from_millis(50)));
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
    assert!(!ensure_store_file(&store, Duration::from_millis(50)));
    held.rollback().unwrap();
    let tables = table_names(&Connection::open(&store).unwrap());
    assert!(!tables.iter().any(|name| name == "guard_browser_sessions"));
}
