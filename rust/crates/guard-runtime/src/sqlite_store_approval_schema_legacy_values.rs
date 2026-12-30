//! Migration-only legacy SQLite values for Review outbox integrity.
//!
//! The former Python migration preserved SQLite BLOB cells and hashed Python
//! scalar spellings. Ordinary native store JSON rows still reject BLOBs. Do
//! not expand that runtime boundary: these helpers are local to the schema
//! transaction, never serialize or send raw identity values.

use std::collections::BTreeMap;

use rusqlite::types::{Value, ValueRef};
use rusqlite::Connection;
use serde_json::Value as Json;

use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_outbox_identity::payload_digest_text;

pub(super) type RawRow = BTreeMap<String, Value>;
const MAX_BLOB_BYTES: usize = 4 * 1024 * 1024;
const MAX_QUERY_BLOB_BYTES: usize = 16 * 1024 * 1024;
const MAX_REPR_BYTES: usize = 4 * 1024 * 1024;
const HEX: &[u8; 16] = b"0123456789abcdef";

pub(super) fn invalid() -> StoreError {
    StoreError::Invalid("native_guard_store_bootstrap_outbox_value_unrepresentable")
}

/// Preserve raw SQLite types in the bounded legacy migration. A malformed
/// UTF-8 TEXT cell is still an error (as in Python sqlite3). Bound new BLOB
/// allocations without adding a limit to ordinary historic TEXT rows.
pub(super) fn query_raw(connection: &Connection, sql: &str) -> StoreResult<Vec<RawRow>> {
    let mut statement = connection.prepare(sql)?;
    let names: Vec<_> = statement.column_names().map(str::to_owned).collect();
    let mut rows = statement.query([])?;
    let mut result = Vec::new();
    let mut blob_bytes = 0_usize;
    while let Some(row) = rows.next()? {
        let mut values = RawRow::new();
        for (index, name) in names.iter().enumerate() {
            let value = match row.get_ref(index)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(value) => Value::Integer(value),
                ValueRef::Real(value) => Value::Real(value),
                ValueRef::Text(bytes) => Value::Text(
                    std::str::from_utf8(bytes)
                        .map_err(|_| invalid())?
                        .to_owned(),
                ),
                ValueRef::Blob(bytes) => {
                    blob_bytes = blob_bytes.checked_add(bytes.len()).ok_or_else(invalid)?;
                    if bytes.len() > MAX_BLOB_BYTES || blob_bytes > MAX_QUERY_BLOB_BYTES {
                        return Err(invalid());
                    }
                    Value::Blob(bytes.to_vec())
                }
            };
            values.insert(name.clone(), value);
        }
        result.push(values);
    }
    Ok(result)
}

pub(super) fn field<'a>(row: &'a RawRow, name: &str) -> StoreResult<&'a Value> {
    row.get(name).ok_or_else(invalid)
}

pub(super) fn integer(row: &RawRow, name: &str) -> StoreResult<i64> {
    match field(row, name)? {
        Value::Integer(value) => Ok(*value),
        _ => Err(invalid()),
    }
}

/// Exact CPython str(bytes) spelling: quote selection, ASCII escaping and
/// lower-case hex. The budget bounds the complete expansion of all malformed
/// BLOB fields in one digest operation. Nothing is echoed outside the DB.
fn bytes_repr(bytes: &[u8], remaining: &mut usize) -> StoreResult<String> {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') {
        b'"'
    } else {
        b'\''
    };
    if *remaining < 3 {
        return Err(invalid());
    }
    *remaining -= 3;
    let mut out = String::from("b");
    out.push(char::from(quote));
    for &byte in bytes {
        let count = match byte {
            b'\t' | b'\n' | b'\r' | b'\\' => 2,
            b if b == quote => 2,
            0x20..=0x7e => 1,
            _ => 4,
        };
        *remaining = remaining.checked_sub(count).ok_or_else(invalid)?;
        match byte {
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b if b == quote || b == b'\\' => {
                out.push('\\');
                out.push(char::from(b));
            }
            0x20..=0x7e => out.push(char::from(byte)),
            _ => {
                out.push_str("\\x");
                out.push(char::from(HEX[(byte >> 4) as usize]));
                out.push(char::from(HEX[(byte & 0xf) as usize]));
            }
        }
    }
    out.push(char::from(quote));
    Ok(out)
}

fn python_str(value: &Value, remaining: &mut usize) -> StoreResult<String> {
    Ok(match value {
        Value::Null => "None".to_owned(),
        Value::Integer(value) => value.to_string(),
        Value::Real(value) if value.is_nan() => "nan".to_owned(),
        Value::Real(value) if *value == f64::INFINITY => "inf".to_owned(),
        Value::Real(value) if *value == f64::NEG_INFINITY => "-inf".to_owned(),
        Value::Real(value) => guard_contracts::python_float_repr(*value),
        Value::Text(value) => value.clone(),
        Value::Blob(value) => bytes_repr(value, remaining)?,
    })
}

pub(super) fn scalar_text(value: &Value) -> StoreResult<String> {
    let mut remaining = MAX_REPR_BYTES;
    python_str(value, &mut remaining)
}

/// Existing native digest primitive remains the sole HMAC implementation.
/// Python uses an empty binding component for NULL, but str(None) when
/// rendering the payload itself. Stored BLOBs are not converted in SQL.
pub(super) fn digest(payload: &Value, binding: &[Value; 5]) -> StoreResult<String> {
    let mut remaining = MAX_REPR_BYTES;
    let payload = python_str(payload, &mut remaining)?;
    let mut texts = [
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    ];
    for (text, value) in texts.iter_mut().zip(binding) {
        if !matches!(value, Value::Null) {
            *text = python_str(value, &mut remaining)?;
        }
    }
    Ok(payload_digest_text(
        &payload,
        [&texts[0], &texts[1], &texts[2], &texts[3], &texts[4]],
    ))
}

/// Only represent values which the existing JSON snapshot serializer already
/// handles. Python JSON serialization of BLOB snapshot fields raises, too.
pub(super) fn json_scalar(value: &Value) -> StoreResult<Json> {
    Ok(match value {
        Value::Null => Json::Null,
        Value::Integer(value) => Json::from(*value),
        Value::Real(value) if value.is_finite() => Json::from(*value),
        Value::Text(value) => Json::from(value.clone()),
        _ => return Err(invalid()),
    })
}

pub(super) fn identity(row: &RawRow, columns: [&str; 5]) -> StoreResult<[Value; 5]> {
    let mut out = [
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
    ];
    for (slot, name) in out.iter_mut().zip(columns) {
        *slot = field(row, name)?.clone();
    }
    Ok(out)
}
