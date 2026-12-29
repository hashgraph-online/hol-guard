//! Pure legacy local-CLI authority migration prerequisites.
//! Test-only: derive historical digests/plans from synthetic rows, never
//! insert authority, alter a marker, provision a key, or execute a command.

use std::collections::HashSet;
use std::fmt::Write;

use guard_runtime_pyjson::{
    escaped_code_points, parse_escaping_lone_surrogates, JsonFailure, PyVal,
};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::Connection;
use serde_json::{Number, Value};
use sha2::{Digest, Sha256};

use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_json::dumps_sorted;

const MAX_SNAPSHOT_BYTES: usize = 2_000_000;
const MAX_SNAPSHOT_TOOLS: usize = 10_000;

fn unsupported() -> StoreError {
    StoreError::Invalid("legacy_local_cli_authority_value_unrepresentable")
}

/// Python json.dumps(tuple(row), separators=(",", ":")) for raw SQLite
/// scalars. Do not pass through a text/int coercer: a historical text "1"
/// hashes differently from INTEGER 1. A BLOB was not JSON serializable.
fn provider_cell(value: ValueRef<'_>) -> StoreResult<String> {
    let value = match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(number) => Value::Number(number.into()),
        ValueRef::Real(number) if number.is_nan() => return Ok("NaN".into()),
        ValueRef::Real(number) if number == f64::INFINITY => return Ok("Infinity".into()),
        ValueRef::Real(number) if number == f64::NEG_INFINITY => return Ok("-Infinity".into()),
        ValueRef::Real(number) => Value::Number(Number::from_f64(number).ok_or_else(unsupported)?),
        ValueRef::Text(bytes) => Value::String(
            std::str::from_utf8(bytes)
                .map_err(|_| unsupported())?
                .to_owned(),
        ),
        ValueRef::Blob(_) => return Err(unsupported()),
    };
    dumps_sorted(&value).ok_or_else(unsupported)
}

/// Exact v9 provider fingerprint over the historical SQL ordering. Pure
/// read: no grant, marker or digest row is written by this prerequisite.
pub(super) fn provider_digest(
    connection: &Connection,
    cli_id: &SqlValue,
    identity: &SqlValue,
) -> StoreResult<String> {
    let SqlValue::Text(identity_text) = identity else {
        return Err(unsupported());
    };
    let mut digest = Sha256::new();
    digest.update(identity_text.as_bytes());
    let mut query = connection.prepare(
        "select tool_slug, authority_hash, full_schema from local_mcp_provider_action
         where cli_id = ? and identity_hash = ? order by tool_slug",
    )?;
    let mut rows = query.query(rusqlite::params![cli_id, identity])?;
    while let Some(row) = rows.next()? {
        digest.update(b"[");
        for index in 0_usize..3 {
            if index != 0 {
                digest.update(b",");
            }
            digest.update(provider_cell(row.get_ref(index)?)?.as_bytes());
        }
        digest.update(b"]");
    }
    Ok(hex::encode(digest.finalize()))
}

/// Render Python ensure_ascii JSON for the lossless parser's escaped
/// strings. A genuine private-use scalar or prefix cannot collide with a
/// lone surrogate; sort dict keys by decoded Unicode code points.
fn ascii_string(out: &mut String, text: &str) -> Option<()> {
    out.push('"');
    for cp in escaped_code_points(text) {
        match cp {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from_u32(cp)?),
            0..=0xffff => write!(out, "\\u{cp:04x}").ok()?,
            0x10000..=0x10ffff => {
                let offset = cp - 0x10000;
                let high = 0xd800 + (offset >> 10);
                let low = 0xdc00 + (offset & 0x3ff);
                write!(out, "\\u{high:04x}\\u{low:04x}").ok()?;
            }
            _ => return None,
        }
    }
    out.push('"');
    Some(())
}

fn canonical_shape(out: &mut String, value: &PyVal) -> Option<()> {
    enum Part<'a> {
        Value(&'a PyVal),
        Text(&'a str),
        Token(char),
    }
    let mut pending = vec![Part::Value(value)];
    while let Some(part) = pending.pop() {
        match part {
            Part::Token(token) => out.push(token),
            Part::Text(text) => ascii_string(out, text)?,
            Part::Value(value) => match value {
                PyVal::Null => out.push_str("null"),
                PyVal::Bool(true) => out.push_str("true"),
                PyVal::Bool(false) => out.push_str("false"),
                PyVal::Int(decimal) => out.push_str(decimal),
                PyVal::Float(number) => {
                    // The old authority hash requires allow_nan=False.
                    let number = Number::from_f64(*number)?;
                    out.push_str(&dumps_sorted(&Value::Number(number))?);
                }
                PyVal::Str(text) => ascii_string(out, text)?,
                PyVal::List(items) => {
                    out.push('[');
                    pending.push(Part::Token(']'));
                    for (index, item) in items.iter().enumerate().rev() {
                        pending.push(Part::Value(item));
                        if index != 0 {
                            pending.push(Part::Token(','));
                        }
                    }
                }
                PyVal::Dict(entries) => {
                    let mut sorted: Vec<_> = entries.iter().collect();
                    sorted.sort_by(|left, right| {
                        escaped_code_points(&left.0).cmp(escaped_code_points(&right.0))
                    });
                    out.push('{');
                    pending.push(Part::Token('}'));
                    for (index, (key, item)) in sorted.into_iter().enumerate().rev() {
                        pending.push(Part::Value(item));
                        pending.push(Part::Token(':'));
                        pending.push(Part::Text(key));
                        if index != 0 {
                            pending.push(Part::Token(','));
                        }
                    }
                }
            },
        }
    }
    Some(())
}

fn tool_digest(tool: &PyVal) -> Option<String> {
    tool.get("inputSchema")?.as_dict()?;
    let mut out = String::from("{");
    // Python sort_keys=True sorts these exact three keys, regardless of
    // whether each optional field was present.
    for (index, key) in ["annotations", "inputSchema", "outputSchema"]
        .iter()
        .enumerate()
    {
        if index != 0 {
            out.push(',');
        }
        ascii_string(&mut out, key)?;
        out.push(':');
        canonical_shape(&mut out, tool.get(key).unwrap_or(&PyVal::Null))?;
    }
    out.push('}');
    Some(hex::encode(Sha256::digest(out.as_bytes())))
}

/// Exact v10 planned tool digests: no authority row writes. An invalid
/// snapshot or duplicate accepted tool name means the historical rebuild
/// leaves no rows. Lossless parser errors beyond the supported Python
/// recursion/digit semantics are a transaction hold, never name coercion.
pub(super) fn tool_plan(raw: ValueRef<'_>) -> StoreResult<Vec<(String, String)>> {
    let ValueRef::Text(bytes) = raw else {
        return Ok(Vec::new());
    };
    let raw = std::str::from_utf8(bytes).map_err(|_| unsupported())?;
    if raw.len() > MAX_SNAPSHOT_BYTES {
        return Ok(Vec::new());
    }
    let snapshot = match parse_escaping_lone_surrogates(raw) {
        Ok(value) => value,
        Err(JsonFailure::Syntax | JsonFailure::IntegerLimit) => return Ok(Vec::new()),
        Err(_) => return Err(unsupported()),
    };
    if !matches!(snapshot.get("complete"), Some(PyVal::Bool(_))) {
        return Ok(Vec::new());
    }
    let Some(tools) = snapshot.get("tools").and_then(PyVal::as_list) else {
        return Ok(Vec::new());
    };
    if tools.len() > MAX_SNAPSHOT_TOOLS {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let mut planned = Vec::new();
    for tool in tools {
        let Some(name) = tool.get("name").and_then(PyVal::as_str) else {
            continue;
        };
        let Some(digest) = tool_digest(tool) else {
            continue;
        };
        if !seen.insert(name) {
            return Ok(Vec::new());
        }
        planned.push((name, digest));
    }
    // Python detects accepted-name duplicates before SQLite encodes the
    // names. Only after that all-or-none plan is complete may an otherwise
    // accepted lone-surrogate name fail as its historical insert did.
    planned
        .into_iter()
        .map(|(name, digest)| {
            let name: String = escaped_code_points(name)
                .map(|cp| char::from_u32(cp).ok_or_else(unsupported))
                .collect::<StoreResult<_>>()?;
            Ok((name, digest))
        })
        .collect()
}

#[cfg(test)]
#[path = "sqlite_store_local_cli_legacy_oracle_tests.rs"]
mod tests;
