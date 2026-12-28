//! Compare the existing production generated fresh recovery schema to the
//! complete native engine before changing the staging implementation.

use super::*;
use rusqlite::types::Value as SqlValue;
use std::collections::BTreeMap;

pub(super) const GENERATED: &str = include!("../data/sqlite-recovery-schema/include.rs");
const NOW: &str = "2025-01-02T00:00:00+00:00";

/// SQL lexical comparison for the static SQLite-owned schema. Ignore
/// formatting and unquoted ASCII case, retain quoted identifiers, string
/// contents, punctuation and token boundaries. No execution or rewriting.
fn tokens(sql: &str) -> Vec<String> {
    let mut chars = sql.chars().peekable();
    let mut result = Vec::new();
    while let Some(ch) = chars.next() {
        if ch.is_whitespace() {
            continue;
        }
        if ch == '-' && chars.peek() == Some(&'-') {
            chars.next();
            while chars.next().is_some_and(|next| next != '\n') {}
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut closed = false;
            while let Some(next) = chars.next() {
                if next == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    closed = true;
                    break;
                }
            }
            assert!(closed, "unterminated comment in static DDL");
            continue;
        }
        if matches!(ch, '\'' | '"' | '`' | '[') {
            let end = if ch == '[' { ']' } else { ch };
            let mut text = String::from(ch);
            let mut closed = false;
            while let Some(next) = chars.next() {
                text.push(next);
                if next == end {
                    if ch != '[' && chars.peek() == Some(&end) {
                        text.push(chars.next().unwrap());
                    } else {
                        closed = true;
                        break;
                    }
                }
            }
            assert!(closed, "unterminated literal or identifier in static DDL");
            result.push(text);
            continue;
        }
        if ch.is_alphanumeric() || ch == '_' {
            let mut text = String::from(ch.to_ascii_lowercase());
            while chars
                .peek()
                .is_some_and(|next| next.is_alphanumeric() || *next == '_')
            {
                text.push(chars.next().unwrap().to_ascii_lowercase());
            }
            result.push(text);
        } else {
            result.push(ch.to_string());
        }
    }
    result
}

type Objects = BTreeMap<(String, String, String), Option<Vec<String>>>;

fn objects(db: &Connection) -> Objects {
    db.prepare("select type, name, tbl_name, sql from sqlite_schema order by type, name")
        .unwrap()
        .query_map([], |row| {
            Ok((
                (row.get(0)?, row.get(1)?, row.get(2)?),
                row.get::<_, Option<String>>(3)?.map(|sql| tokens(&sql)),
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn trigger_order(db: &Connection) -> Vec<String> {
    db.prepare("select name from sqlite_schema where type='trigger' order by rowid")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn valid_date(text: &str, allow_legacy_sqlite: bool) -> bool {
    chrono::DateTime::parse_from_rfc3339(text).is_ok()
        || (allow_legacy_sqlite
            && chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S").is_ok())
}

fn normalize(table: &str, fields: &[String], row: &mut [SqlValue]) {
    // The generator itself substitutes only these three tables' clocks and
    // the fresh UUID. All other stored values compare byte/type-exactly.
    for (index, name) in fields.iter().enumerate() {
        let field = (table, name.as_str());
        match field {
            ("guard_devices", "installation_id") => {
                let SqlValue::Text(value) = &row[index] else {
                    panic!("non-text installation id")
                };
                let bytes = value.as_bytes();
                assert!(
                    bytes.len() == 32
                        && bytes
                            .iter()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
                );
                assert_eq!(bytes[12], b'4');
                assert!(b"89ab".contains(&bytes[16]));
                row[index] = SqlValue::Text("<fresh uuid v4>".to_owned());
            }
            ("guard_devices", "created_at" | "updated_at")
            | ("schema_migrations", "applied_at")
            | ("sync_state", "updated_at") => {
                let SqlValue::Text(value) = &row[index] else {
                    panic!("non-text seed clock")
                };
                let legacy_sqlite = table == "schema_migrations"
                    && matches!(row.first(), Some(SqlValue::Integer(26 | 29)));
                assert!(valid_date(value, legacy_sqlite), "invalid {table}.{name}");
                row[index] = SqlValue::Text("<fresh timestamp>".to_owned());
            }
            _ => {}
        }
    }
}

fn table_rows(db: &Connection, table: &str) -> Vec<Vec<SqlValue>> {
    let mut query = db
        .prepare(&format!(
            "select * from {} order by rowid",
            identifier(table)
        ))
        .unwrap();
    let fields: Vec<String> = query.column_names().map(str::to_owned).collect();
    query
        .query_map([], |row| {
            let mut values = Vec::with_capacity(fields.len());
            for index in 0..fields.len() {
                values.push(row.get::<_, SqlValue>(index)?);
            }
            normalize(table, &fields, &mut values);
            Ok(values)
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn settings(db: &Connection) {
    assert_eq!(
        db.pragma_query_value(None, "auto_vacuum", |row| row.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        db.pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
            .unwrap(),
        "delete"
    );
    assert_eq!(
        db.pragma_query_value(None, "synchronous", |row| row.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert!(!db
        .prepare("pragma foreign_key_check")
        .unwrap()
        .exists([])
        .unwrap());
    assert!(db.is_autocommit());
}

pub(super) fn assert_equivalent(
    generated: &Connection,
    native: &Connection,
    historical_stats: bool,
) {
    let expected = objects(generated);
    let actual = objects(native);
    if historical_stats {
        // The historical initializer actually runs optimize; the generated
        // recovery exporter deliberately excludes sqlite_* objects. These
        // are the only expected additional SQLite-owned planner tables.
        let extra: Vec<_> = actual
            .keys()
            .filter(|object| !expected.contains_key(*object))
            .cloned()
            .collect();
        assert_eq!(
            extra,
            [
                (
                    "table".to_owned(),
                    "sqlite_stat1".to_owned(),
                    "sqlite_stat1".to_owned()
                ),
                (
                    "table".to_owned(),
                    "sqlite_stat4".to_owned(),
                    "sqlite_stat4".to_owned()
                ),
            ]
        );
        assert_eq!(actual.len(), expected.len() + 2);
        assert!(expected.keys().all(|object| actual.contains_key(object)));
    } else {
        // The proposed fresh staging path must match every object, including
        // the absence of statistics. No exception or normalization here.
        assert_eq!(
            actual.keys().collect::<Vec<_>>(),
            expected.keys().collect::<Vec<_>>()
        );
        assert!(!actual
            .keys()
            .any(|(_, name, _)| name.starts_with("sqlite_stat")));
    }
    for (object, sql) in &expected {
        assert_eq!(&actual[object], sql, "schema object {object:?}");
    }
    assert_eq!(trigger_order(native), trigger_order(generated));
    for (kind, name, _) in expected.keys() {
        if kind == "table" {
            if historical_stats && name == "sqlite_sequence" {
                // A historical zero-row approval UPDATE compiles the
                // outbox AUTOINCREMENT trigger and seeds this counter at 0.
                // The generated exporter excludes sqlite_* seed rows.
                assert!(table_rows(generated, name).is_empty());
                assert_eq!(
                    table_rows(native, name),
                    vec![vec![
                        SqlValue::Text("guard_review_outbox_events".to_owned()),
                        SqlValue::Integer(0),
                    ]]
                );
                continue;
            }
            assert_eq!(
                table_rows(native, name),
                table_rows(generated, name),
                "seed table {name}"
            );
        }
    }
}

#[test]
fn fresh_engine_matches_existing_generated_recovery_objects_rows_and_trigger_order() {
    let directory = tempfile::tempdir().unwrap();
    let generated_path = directory.path().join("generated.db");
    let native_path = directory.path().join("native.db");
    let generated = Connection::open(&generated_path).unwrap();
    generated
        .execute_batch("pragma journal_mode=delete; pragma synchronous=full;")
        .unwrap();
    generated.execute_batch(GENERATED).unwrap();
    settings(&generated);
    let native = Connection::open(&native_path).unwrap();
    native
        .execute_batch(
            "pragma journal_mode=delete; pragma synchronous=full; pragma auto_vacuum=incremental;",
        )
        .unwrap();
    let (native, wake) = bootstrap(
        native,
        &mut || NOW.to_owned(),
        &mut || NOW.to_owned(),
        false,
    )
    .unwrap();
    assert_eq!(wake, Some(0));
    settings(&native);
    assert_equivalent(&generated, &native, true);
    generated.close().unwrap();
    native.close().unwrap();
    // Stage publication carries one DB file, not an open transaction or WAL.
    for path in [generated_path, native_path] {
        let reopened =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert!(!reopened
            .prepare("pragma foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap());
        assert!(local::current(&reopened).unwrap());
        assert_eq!(
            reopened
                .query_row(
                    "select generation from guard_review_outbox_wake_state",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }
}

#[test]
fn historical_empty_reopen_initializes_only_outbox_sequence() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(GENERATED).unwrap();
    assert!(table_rows(&db, "approval_requests").is_empty());
    assert!(table_rows(&db, "guard_review_outbox_events").is_empty());
    assert!(table_rows(&db, "sqlite_sequence").is_empty());
    let tx = db.transaction().unwrap();
    approval::reopen_wait_timeout(&tx).unwrap();
    tx.commit().unwrap();
    assert!(table_rows(&db, "approval_requests").is_empty());
    assert!(table_rows(&db, "guard_review_outbox_events").is_empty());
    assert_eq!(
        table_rows(&db, "sqlite_sequence"),
        vec![vec![
            SqlValue::Text("guard_review_outbox_events".to_owned()),
            SqlValue::Integer(0),
        ]]
    );
}

#[test]
fn static_schema_tokens_do_not_erase_quoted_values_or_token_boundaries() {
    assert_eq!(
        tokens("CREATE TABLE t (v TEXT DEFAULT 'A B')"),
        tokens("create table t(v text default 'A B')")
    );
    assert_ne!(
        tokens("create table t(v text default 'A B')"),
        tokens("create table t(v text default 'a b')")
    );
    assert_ne!(tokens("x <= 1"), tokens("x < 1"));
    assert_ne!(
        tokens("x INTEGER PRIMARY KEY"),
        tokens("x INTEGER PRIMARYKEY")
    );
}

fn new_stage(path: &std::path::Path) -> (std::fs::File, Connection) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).unwrap();
    let connection = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    connection
        .execute_batch("pragma journal_mode=delete; pragma synchronous=full;")
        .unwrap();
    (file, connection)
}

#[test]
fn prospective_fresh_stage_entrypoint_matches_generated_and_returns_one_closed_db() {
    let directory = tempfile::tempdir().unwrap();
    let generated_path = directory.path().join("generated.db");
    let native_path = directory.path().join("native.db");
    let (generated_file, generated) = new_stage(&generated_path);
    generated.execute_batch(GENERATED).unwrap();
    let (native_file, native) = new_stage(&native_path);
    native
        .execute_batch("pragma auto_vacuum=incremental;")
        .unwrap();
    let native =
        bootstrap_fresh_stage(native, &mut || NOW.to_owned(), &mut || NOW.to_owned()).unwrap();
    settings(&generated);
    settings(&native);
    assert_equivalent(&generated, &native, false);
    generated.close().unwrap();
    generated_file.sync_all().unwrap();
    native.close().unwrap();
    native_file.sync_all().unwrap();
    // No journal/WAL sidecar or unclosed transaction is part of a stage.
    let mut names: Vec<_> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["generated.db", "native.db"].map(std::ffi::OsString::from)
    );
    let reopened =
        Connection::open_with_flags(&native_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    assert!(local::current(&reopened).unwrap());
    assert!(!reopened
        .prepare("pragma foreign_key_check")
        .unwrap()
        .exists([])
        .unwrap());
}

#[test]
fn prospective_fresh_stage_refuses_nonempty_database_before_any_schema_mutation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("not-fresh.db");
    let (_file, db) = new_stage(&path);
    db.execute_batch("create table sentinel(value text); insert into sentinel values ('original')")
        .unwrap();
    let result = bootstrap_fresh_stage(db, &mut || NOW.to_owned(), &mut || NOW.to_owned());
    assert!(matches!(
        result,
        Err(Failure::RolledBack(Cause::Store(StoreError::Invalid(
            "staged_schema_not_empty"
        ))))
    ));
    let reopened =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(
        reopened
            .query_row("select value from sentinel", [], |row| row
                .get::<_, String>(0))
            .unwrap(),
        "original"
    );
    let names = reopened
        .prepare("select name from sqlite_schema order by name")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(names, ["sentinel"]);
}

#[test]
fn fresh_stage_maintenance_refuses_existing_stats_without_deleting_or_rewriting_them() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "create table sentinel(value integer); create index sentinel_idx on sentinel(value);
        insert into sentinel values(1),(2); analyze;",
    )
    .unwrap();
    let expected = objects(&db);
    let stats: Vec<_> = expected
        .keys()
        .filter(|(_, name, _)| name.starts_with("sqlite_stat"))
        .map(|(_, name, _)| name.as_str())
        .collect();
    assert_eq!(stats, ["sqlite_stat1", "sqlite_stat4"]);
    let first = table_rows(&db, "sqlite_stat1");
    let fourth = table_rows(&db, "sqlite_stat4");
    let transaction = db.transaction().unwrap();
    assert!(matches!(
        maintenance::migrate_fresh_stage(&transaction, &mut || NOW.to_owned()),
        Err(rusqlite::Error::InvalidQuery)
    ));
    transaction.rollback().unwrap();
    assert_eq!(objects(&db), expected);
    assert_eq!(table_rows(&db, "sqlite_stat1"), first);
    assert_eq!(table_rows(&db, "sqlite_stat4"), fourth);
}
