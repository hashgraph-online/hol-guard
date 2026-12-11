//! The effect row that marks a native-review Allow once as spent.
//!
//! One row per logical approval: the key binds the review identity to the
//! instant the user resolved it, so every same-instant decision is spent
//! together.

use rusqlite::Connection;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::guard_store_db::{exec, StoreResult};

const EVENT_NAME: &str = "native-review.once-consumed";

pub(crate) fn effect_key(artifact_hash: &str, approved_iso: &str) -> String {
    hex::encode(Sha256::digest(
        format!("native-review-once-v3\0{artifact_hash}\0{approved_iso}").as_bytes(),
    ))
}

pub(crate) fn insert_effect(
    connection: &Connection,
    artifact_hash: &str,
    approved_iso: &str,
    request_id: &str,
    current_iso: &str,
) -> StoreResult<bool> {
    let inserted = exec(
        connection,
        "insert or ignore into guard_continuation_effects \
         (effect_key, request_id, evidence_id, event_name, created_at) \
         values (?, ?, ?, ?, ?)",
        &[
            Value::from(effect_key(artifact_hash, approved_iso)),
            Value::from(request_id),
            Value::from(artifact_hash),
            Value::from(EVENT_NAME),
            Value::from(current_iso),
        ],
    )?;
    Ok(inserted == 1)
}

/// Removes the spend `insert_effect` wrote for this approval at
/// `current_iso`, and nothing else: the same key spent at another instant,
/// by a live resume or another retry, stays spent.
pub(crate) fn delete_effect(
    connection: &Connection,
    artifact_hash: &str,
    approved_iso: &str,
    current_iso: &str,
) -> StoreResult<bool> {
    let deleted = exec(
        connection,
        "delete from guard_continuation_effects \
         where effect_key = ? and event_name = ? and created_at = ?",
        &[
            Value::from(effect_key(artifact_hash, approved_iso)),
            Value::from(EVENT_NAME),
            Value::from(current_iso),
        ],
    )?;
    Ok(deleted == 1)
}
