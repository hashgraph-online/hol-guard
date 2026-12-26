//! Read-only byte pages of two fixed bundle rows. Full content witnesses
//! come from the initial and confirming trust snapshots, not page echoes.

use base64ct::{Base64, Encoding};
use guard_policy_snapshot::digest_bytes;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use super::{bundle_key, BUNDLE_INLINE_BYTES, LAST_GOOD_KEY};
use crate::guard_store_args::Args;
use crate::guard_store_db::{query_one, value_error, Row, StoreResult};

pub(super) const PAGE_BYTES: usize = 512 * 1024;
// Policy bundle authority accepts 3 MiB compact JSON *characters*, while the
// activation writer stores default ASCII-escaped JSON with separator spaces.
// A Unicode scalar needs at most twelve ASCII bytes (a surrogate pair); the
// same bound also covers the one added space per separator.
pub(super) const MAX_STORED_BYTES: usize = 12 * 3 * 1024 * 1024;
const MAX_TIMESTAMP_BYTES: usize = 128;

pub(super) fn stamp(encoded: &str, updated_at: &str, key: &str) -> Value {
    json!({
        "bundle": if key == LAST_GOOD_KEY { "last_good" } else { "current" },
        "updated_at": updated_at,
        "bytes": encoded.len(),
        "sha256": format!("sha256:{}", digest_bytes(encoded.as_bytes())),
    })
}

/// Bound the selected cell before SQLite copies it into the Rust row. An
/// oversized/corrupt row is a failure, not an absent bundle or a raw fallback.
pub(super) fn bounded_bundle_row(connection: &Connection, key: &str) -> StoreResult<Option<Row>> {
    let row = query_one(
        connection,
        "select case when typeof(payload_json) = 'text' \
                and length(cast(payload_json as blob)) <= ? then payload_json end as payload_json, \
                case when typeof(updated_at) = 'text' \
                and length(cast(updated_at as blob)) <= ? then updated_at end as updated_at \
         from sync_state where state_key = ?",
        &[
            Value::from(MAX_STORED_BYTES as u64),
            Value::from(MAX_TIMESTAMP_BYTES as u64),
            Value::from(key),
        ],
    )?;
    if row.as_ref().is_some_and(|row| {
        row.get("payload_json").and_then(Value::as_str).is_none()
            || row.get("updated_at").and_then(Value::as_str).is_none()
    }) {
        return value_error("policy_bundle_stored_limit_or_type_invalid");
    }
    Ok(row)
}

pub(super) fn read(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let role = args.str("bundle")?;
    let key = bundle_key(Some(role))?;
    let Ok(offset) = usize::try_from(args.int("offset")?) else {
        return value_error("policy_bundle_offset_invalid");
    };
    let expected = args.object("stamp")?;
    let (Some(length), Some(updated)) = (
        expected.get("bytes").and_then(Value::as_u64),
        expected.get("updated_at").and_then(Value::as_str),
    ) else {
        return value_error("policy_bundle_stamp_invalid");
    };
    if expected.len() != 4
        || expected.get("bundle").and_then(Value::as_str) != Some(role)
        || updated.len() > MAX_TIMESTAMP_BYTES
        || length <= BUNDLE_INLINE_BYTES as u64
        || length > MAX_STORED_BYTES as u64
        || !expected
            .get("sha256")
            .and_then(Value::as_str)
            .is_some_and(valid_digest)
    {
        return value_error("policy_bundle_stamp_invalid");
    }
    let length = length as usize;
    if offset >= length || offset % PAGE_BYTES != 0 {
        return value_error("policy_bundle_offset_invalid");
    }
    let end = offset.saturating_add(PAGE_BYTES).min(length);
    // Exact metadata predicates and a bounded byte slice, rather than reading
    // and hashing up to 36 MiB for every page. The host checks the assembled
    // bytes against the independently hashed initial AND final snapshots.
    // The echoed digest is correlation only, not a page-level content proof.
    let page: Option<Vec<u8>> = connection
        .query_row(
            "select substr(cast(payload_json as blob), ?, ?) from sync_state \
             where state_key = ? and typeof(payload_json) = 'text' \
             and length(cast(payload_json as blob)) = ? and updated_at = ?",
            params![
                offset as i64 + 1,
                (end - offset) as i64,
                key,
                length as i64,
                updated,
            ],
            |row| row.get(0),
        )
        .optional()?;
    let Some(page) = page else {
        return Ok(json!({"changed": true}));
    };
    if page.len() != end - offset {
        return value_error("policy_bundle_page_length_invalid");
    }
    Ok(json!({
        "changed": false,
        "stamp": expected,
        "offset": offset,
        "next_offset": end,
        "page_b64": Base64::encode_string(&page),
    }))
}

fn valid_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|suffix| {
        suffix.len() == 64
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}
