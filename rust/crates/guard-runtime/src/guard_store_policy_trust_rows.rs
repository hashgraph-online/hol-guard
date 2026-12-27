//! The `sync_state` rows a cached policy bundle is judged against, read in one
//! snapshot: the bundle, the keyrings and checkpoint that decide whether it is
//! still live authority, the workspace it must belong to, and the delivery
//! rows the local policy status reports beside it.
//!
//! Port of the separate raw sync-payload reads in `synced_policy.py`,
//! `routes/policy_sync_call.py`, `policy_delivery_status.py` and
//! `review_signature_verification.py`. Reading them one by one let a sync
//! land between two reads, so a bundle could be judged against a keyring or
//! workspace from a different sync. The Review verification keyring write
//! lives here too.
//!
//! A reply is capped at 2 MiB while the bundle authority accepts 3 MiB of
//! compact JSON characters. The cached ASCII-escaped row can be larger. A
//! bundle larger than half the cap is replaced by a content-bound stamp; the
//! caller joins native byte pages and confirms a second full trust snapshot.
//! Readers needing only the keyrings ask for `keys_only` and never carry it.
//!
//! `bundle: "last_good"` puts the last good bundle in the bundle's place, so
//! the fallback a rejected sync keeps is judged against the keyrings of the
//! same snapshot it was read in.

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{query_one, text, value_error, StoreError, StoreResult};
use crate::guard_store_sync_state::{read_payload, write_encoded};

const BUNDLE_KEY: &str = "policy_bundle";
const LAST_GOOD_KEY: &str = "policy_bundle_last_good";
const KEYRING_KEY: &str = "policy_bundle_keyring";
const CHECKPOINT_KEY: &str = "policy_bundle_acceptance_checkpoint";
/// `MANAGED_POLICY_BUNDLE_KEYRING_PROVENANCE_STATE_KEY`.
const PROVENANCE_KEY: &str = "managed_policy_bundle_keyring_provenance";
const SUPPLY_CHAIN_KEYRING_KEY: &str = "supply_chain_bundle_keyring";
/// `REVIEW_VERIFICATION_KEYRING_SYNC_KEY`.
const REVIEW_KEYRING_KEY: &str = "guard_review_verification_keyring";
const ACK_KEY: &str = "policy_bundle_ack";
const SYNC_SUMMARY_KEY: &str = "sync_summary";
const LAST_ERROR_KEY: &str = "policy_bundle_last_error";
/// `_OAUTH_LOCAL_CREDENTIALS_STATE_KEY`. Only its workspace id is read.
const OAUTH_CREDENTIALS_KEY: &str = "oauth_local_credentials";
/// Half the 2 MiB response limit, which leaves room for the other rows and
/// the envelope.
const BUNDLE_INLINE_BYTES: usize = 1024 * 1024;

pub(crate) const BUNDLE_PAGES_FEATURE: &str = "guard-store-policy-trust-bundle-pages-v1";

#[path = "guard_store_policy_trust_bundle_pages.rs"]
mod bundle_pages;

/// Whether `method` is one of the policy trust row methods.
pub(crate) fn handles(method: &str) -> bool {
    matches!(
        method,
        "policy_bundle_trust_rows"
            | "policy_bundle_trust_rows_paged"
            | "policy_bundle_trust_page"
            | "record_review_verification_keyring"
    )
}

pub(crate) fn dispatch(
    connection: &Connection,
    method: &str,
    args: &Args<'_>,
) -> StoreResult<Value> {
    match method {
        "policy_bundle_trust_rows" | "policy_bundle_trust_rows_paged" => trust_rows(
            connection,
            args.flag("keys_only")?,
            bundle_key(args.opt_str("bundle")?)?,
        ),
        "policy_bundle_trust_page" => bundle_pages::read(connection, args),
        "record_review_verification_keyring" => record_review_keyring(connection, args),
        _ => Err(StoreError::Invalid("native_guard_store_method_unknown")),
    }
}

/// The row the named bundle is stored under: the current bundle unless the
/// caller asks for the last good one. Any other name is refused.
fn bundle_key(role: Option<&str>) -> StoreResult<&'static str> {
    match role {
        None | Some("current") => Ok(BUNDLE_KEY),
        Some("last_good") => Ok(LAST_GOOD_KEY),
        Some(_) => value_error("policy_bundle_role_invalid"),
    }
}

/// Every row a cached bundle is judged against, as `get_sync_payload` would
/// return it (an object or array, else `null`), plus the bound workspace id.
/// `keys_only` leaves the bundle out. A bundle too large for the reply is
/// left out too, with `policy_bundle_deferred` set and its row stamp given.
fn trust_rows(connection: &Connection, keys_only: bool, bundle: &str) -> StoreResult<Value> {
    let row = |key: &str| -> StoreResult<Value> {
        Ok(read_payload(connection, key)?.unwrap_or(Value::Null))
    };
    let (bundle, deferred, stamp) = if keys_only {
        (Value::Null, false, Value::Null)
    } else {
        bundle_row(connection, bundle)?
    };
    Ok(json!({
        "policy_bundle": bundle,
        "policy_bundle_deferred": deferred,
        "policy_bundle_stamp": stamp,
        "policy_bundle_keyring": row(KEYRING_KEY)?,
        "acceptance_checkpoint": row(CHECKPOINT_KEY)?,
        "managed_keyring_provenance": row(PROVENANCE_KEY)?,
        "supply_chain_keyring": row(SUPPLY_CHAIN_KEYRING_KEY)?,
        "review_verification_keyring": row(REVIEW_KEYRING_KEY)?,
        "policy_bundle_ack": row(ACK_KEY)?,
        "sync_summary": row(SYNC_SUMMARY_KEY)?,
        "policy_bundle_last_error": row(LAST_ERROR_KEY)?,
        "workspace_id": workspace_id(connection)?,
        "unreadable_rows": unreadable_rows(connection)?,
    }))
}

/// The rows a bundle's signature is checked against.
const TRUST_KEYS: [&str; 5] = [
    KEYRING_KEY,
    CHECKPOINT_KEY,
    PROVENANCE_KEY,
    SUPPLY_CHAIN_KEYRING_KEY,
    REVIEW_KEYRING_KEY,
];

/// The trust rows that are stored but are not JSON. `get_sync_payload`
/// raised on such a row, and reading it as absent would drop a stored key
/// restriction or provenance quarantine, so the caller refuses the snapshot.
fn unreadable_rows(connection: &Connection) -> StoreResult<Value> {
    let mut unreadable = Vec::new();
    for key in TRUST_KEYS {
        let row = query_one(
            connection,
            "select payload_json from sync_state where state_key = ?",
            &[Value::from(key)],
        )?;
        if row.is_some_and(|row| serde_json::from_str::<Value>(text(&row, "payload_json")).is_err())
        {
            unreadable.push(Value::from(key));
        }
    }
    Ok(Value::Array(unreadable))
}

/// The bundle, whether it was left out for size, and the stamp of its row
/// (write time, stored byte length and full content digest) when it was.
fn bundle_row(connection: &Connection, key: &str) -> StoreResult<(Value, bool, Value)> {
    let Some(row) = bundle_pages::bounded_bundle_row(connection, key)? else {
        return Ok((Value::Null, false, Value::Null));
    };
    let encoded = text(&row, "payload_json");
    if encoded.len() > BUNDLE_INLINE_BYTES {
        let stamp = bundle_pages::stamp(encoded, text(&row, "updated_at"), key);
        return Ok((Value::Null, true, stamp));
    }
    let bundle = serde_json::from_str::<Value>(encoded)
        .ok()
        .filter(|payload| payload.is_object() || payload.is_array())
        .unwrap_or(Value::Null);
    Ok((bundle, false, Value::Null))
}

/// `_cloud_workspace_id_from_connection`: the non-blank workspace id of the
/// stored OAuth credentials, else `null`. Nothing else leaves that row.
fn workspace_id(connection: &Connection) -> StoreResult<Value> {
    Ok(read_payload(connection, OAUTH_CREDENTIALS_KEY)?
        .and_then(|mut row| row.as_object_mut()?.remove("workspace_id"))
        .filter(|id| id.as_str().is_some_and(|text| !text.trim().is_empty()))
        .unwrap_or(Value::Null))
}

/// Store the anchored Review verification keys. Every key must be an object;
/// an empty list clears the keyring.
fn record_review_keyring(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let now = args.str("now")?;
    if now.trim().is_empty() {
        return value_error("invalid_now");
    }
    let Some(keys) = args.raw("keys").and_then(Value::as_array) else {
        return value_error("invalid_keys");
    };
    if !keys.iter().all(Value::is_object) {
        return value_error("invalid_keys");
    }
    let encoded = serde_json::to_string(keys)
        .map_err(|_| StoreError::Invalid("native_review_keyring_invalid"))?;
    write_encoded(connection, REVIEW_KEYRING_KEY, &encoded, now)?;
    Ok(Value::Null)
}

#[cfg(test)]
#[path = "guard_store_policy_trust_rows_tests.rs"]
mod tests;
