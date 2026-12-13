//! Look up a stored decision receipt in the hook table and then the prompt
//! table. Keep the raw operation for clients that validate the row themselves.

use rusqlite::Connection;
use serde_json::Value;

use crate::guard_store_args::Args;
use crate::guard_store_db::{query_one, Row, StoreError, StoreResult};
use crate::pyjson;

/// The hook table first, as the Python read looked there first.
const TABLES: [&str; 2] = [
    "native_hook_decision_receipts",
    "native_prompt_decision_receipts",
];
const VALIDATED_READ: &str = "read_validated_native_decision_receipt";

pub(super) fn handles(method: &str) -> bool {
    matches!(method, "get_native_decision_receipt" | VALIDATED_READ)
}

pub(super) fn dispatch(connection: &Connection, method: &str, args: &Args) -> StoreResult<Value> {
    let decision_id = args.str("decision_id")?;
    if !is_decision_id(decision_id) {
        return Ok(Value::Null);
    }
    let checked = method == VALIDATED_READ;
    match lookup(connection, decision_id) {
        Ok(Some(row)) if checked => Ok(validate_stored_receipt(row).unwrap_or(Value::Null)),
        Ok(row) => Ok(row.map_or(Value::Null, Value::Object)),
        Err(StoreError::Invalid("native_guard_store_cell_invalid")) if checked => Ok(Value::Null),
        Err(error) => Err(error),
    }
}

fn lookup(connection: &Connection, decision_id: &str) -> StoreResult<Option<Row>> {
    for table in TABLES {
        let row = query_one(
            connection,
            &format!("select * from {table} where decision_id = ?"),
            &[Value::from(decision_id)],
        )?;
        if let Some(row) = row {
            return Ok(Some(row));
        }
    }
    Ok(None)
}

/// Reconstruct the receipt from SQLite's flags and bounded JSON columns,
/// then verify the content-bound ID against the full reconstructed object.
pub(crate) fn validate_stored_receipt(mut row: Row) -> Option<Value> {
    row.remove("recorded_at");
    for (column, key, limit) in [
        ("command_extensions_json", "command_extensions", 2048),
        ("prompt_risk_classes_json", "prompt_risk_classes", 256),
    ] {
        let Some(raw) = row.remove(column).filter(|value| !value.is_null()) else {
            continue;
        };
        let text = raw.as_str()?;
        if text.chars().take(limit + 1).count() > limit {
            return None;
        }
        let decoded = pyjson::parse(text).ok()?;
        if key != "prompt_risk_classes" || decoded.truthy() {
            row.insert(key.to_owned(), decoded.to_json()?);
        }
    }
    for flag in [
        "workspace_bound",
        "source_ref_external_allowed",
        "observe_mode",
    ] {
        let flag_value = row.get_mut(flag)?;
        if flag_value.is_boolean() {
            continue;
        }
        *flag_value = match flag_value.as_f64()? {
            0.0 => Value::Bool(false),
            1.0 => Value::Bool(true),
            _ => return None,
        };
    }
    let receipt = Value::Object(row);
    crate::edge::standalone_receipt(&receipt, &Value::Null).then_some(receipt)
}

/// A decision ID is 64 lowercase hex characters; anything else names no row.
fn is_decision_id(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
#[path = "guard_store_native_receipt_reads_tests.rs"]
mod tests;
