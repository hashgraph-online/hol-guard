//! Snapshot of legacy first-activation baseline occupancy.

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::guard_store_db::{query_one, StoreResult};

// Legacy reservation reads only occupancy, not the authenticity or contents
// of the saved row. The existing writer independently authenticates it inside
// its immediate transaction; this keeps that boundary unchanged.
pub(super) fn baseline_retained(connection: &Connection) -> StoreResult<Value> {
    const MARKER: &str = "extension_control_schema_migration";
    const SLOT: &str = "extension_command_pack_activation";
    let schema_exists = |name: &str| -> StoreResult<bool> {
        Ok(query_one(
            connection,
            "select 1 as present from sqlite_master where type in ('table', 'view') and name = ? collate nocase",
            &[Value::from(name)],
        )?.is_some())
    };
    let missing = |table| json!({"state": "schema_missing", "table": table});
    if !schema_exists(MARKER)? {
        return Ok(missing(MARKER));
    }
    let marker = query_one(
        connection,
        "select case when typeof(version) in ('integer', 'real') and version in (5, 6) \
         then 1 else 0 end as pack_schema \
         from extension_control_schema_migration where singleton = 1 limit 1",
        &[],
    )?;
    let pack_schema = marker
        .as_ref()
        .and_then(|row| row.get("pack_schema"))
        .and_then(Value::as_i64)
        == Some(1);
    if !pack_schema {
        return Ok(json!({"present": false}));
    }
    if !schema_exists(SLOT)? {
        return Ok(missing(SLOT));
    }
    let occupied = query_one(
        connection,
        "select 1 as present from extension_command_pack_activation where singleton = 1",
        &[],
    )?
    .is_some();
    Ok(json!({"present": occupied}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(connection: &Connection) -> Value {
        baseline_retained(connection).unwrap()
    }

    #[test]
    fn missing_schema_is_distinct_from_empty_legacy_and_retained() {
        let c = Connection::open_in_memory().unwrap();
        assert_eq!(
            report(&c),
            json!({"state": "schema_missing", "table": "extension_control_schema_migration"})
        );
        c.execute_batch("create table extension_control_schema_migration (singleton, version);")
            .unwrap();
        assert_eq!(report(&c), json!({"present": false}));
        for stored in ["4", "'5'", "x'35'", "6.1", "null"] {
            c.execute_batch(&format!("delete from extension_control_schema_migration; insert into extension_control_schema_migration values (1, {stored});")).unwrap();
            assert_eq!(report(&c), json!({"present": false}));
        }
        c.execute_batch("delete from extension_control_schema_migration; insert into extension_control_schema_migration values (1, 5.0);").unwrap();
        assert_eq!(
            report(&c),
            json!({"state": "schema_missing", "table": "extension_command_pack_activation"})
        );
        c.execute_batch("create table extension_command_pack_activation (singleton, record); insert into extension_command_pack_activation values (2, 'irrelevant');").unwrap();
        assert_eq!(report(&c), json!({"present": false}));
        c.execute_batch("insert into extension_command_pack_activation values (1, 'opaque');")
            .unwrap();
        assert_eq!(report(&c), json!({"present": true}));
        c.execute_batch("update extension_control_schema_migration set version=6;")
            .unwrap();
        assert_eq!(report(&c), json!({"present": true}));
    }

    #[test]
    fn only_first_marker_is_considered_and_reads_never_write() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("create table extension_control_schema_migration (singleton, version); insert into extension_control_schema_migration values (1, 4), (1, 5); pragma query_only=on;").unwrap();
        assert_eq!(report(&c), json!({"present": false}));
    }
}
