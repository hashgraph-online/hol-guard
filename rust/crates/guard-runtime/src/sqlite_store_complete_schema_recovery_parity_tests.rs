//! Compare the existing production generated fresh recovery schema to the
//! complete native engine before changing the staging implementation.

use super::*;
use rusqlite::types::Value as SqlValue;
use std::collections::BTreeMap;

const GENERATED: &str = include!("../data/sqlite-recovery-schema/include.rs");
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
    let expected = objects(&generated);
    let actual = objects(&native);
    assert_eq!(
        actual.keys().collect::<Vec<_>>(),
        expected.keys().collect::<Vec<_>>()
    );
    for (object, sql) in &expected {
        assert_eq!(&actual[object], sql, "schema object {object:?}");
    }
    assert_eq!(trigger_order(&native), trigger_order(&generated));
    for (kind, name, _) in expected.keys() {
        if kind == "table" {
            assert_eq!(
                table_rows(&native, name),
                table_rows(&generated, name),
                "seed table {name}"
            );
        }
    }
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
