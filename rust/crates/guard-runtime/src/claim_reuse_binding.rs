//! Re-verification, under the claim's write lock, of the evidence a caller
//! gathered before dispatch.
//!
//! A saved allow is single-use authority. The integrity state, key and
//! policy-bundle identities that decide a claim are procured by the caller
//! outside the store's write lock, so a bundle, keyring, workspace or state
//! change could land between gathering and claiming. Before any member is
//! claimed the resident therefore re-reads the same store-resident sources
//! inside the `BEGIN IMMEDIATE` transaction and refuses the whole batch on any
//! difference. Evidence it cannot bind is never trusted: a missing binding, a
//! missing source or a key that does not match its identity all fail closed.

use guard_contracts::{ClaimDeviceBindingV1, ClaimEvidenceBindingV1};
use guard_policy_snapshot::digest_bytes;
use guard_policy_snapshot::policy_integrity::is_remote_policy_source;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

use crate::claim_reuse::ClaimEvidence;
use crate::guard_store_db::{value_error, StoreError, StoreResult};

/// `sync_state` rows the integrity state is persisted in.
const POLICY_INTEGRITY_STATE_KEY: &str = "policy_integrity";
/// `sync_state` rows a signed policy bundle's validity depends on. All of them
/// must be bound whenever a bundle-derived member is claimed.
pub const BUNDLE_STATE_KEYS: [&str; 5] = [
    "policy_bundle",
    "policy_bundle_keyring",
    "supply_chain_bundle_keyring",
    "managed_policy_bundle_keyring_provenance",
    "policy_bundle_acceptance_checkpoint",
];
/// Where the cloud workspace id the bundle is validated against lives.
const OAUTH_STATE_KEY: &str = "oauth_local_credentials";
const LOCAL_DEVICE_KEY: &str = "local-device";
pub(crate) const POLICY_CLAIM_BINDING_FEATURE: &str = "guard-store-policy-claim-binding-v1";
// 3 MiB of compact bundle characters can expand to 36 MiB in the cached
// ASCII-escaped representation. Other authority documents get ample room,
// but the new direct read is bounded before copying any source into Rust.
const CLAIM_SOURCE_ROW_BYTES: i64 = 48 * 1024 * 1024;
const CLAIM_SOURCE_TOTAL_BYTES: i64 = 96 * 1024 * 1024;
const CLAIM_BINDING_OUTPUT_BYTES: usize = guard_contracts::CLAIM_APPROVAL_REUSE_MAX_BYTES;
const CLAIM_BINDING_LIMIT: &str = "native_guard_store_policy_claim_binding_limit";
/// Length of the key digest embedded in a policy-integrity key id.
const KEY_ID_DIGEST_CHARS: usize = 16;

/// Which evidence the selected members actually consult.
#[derive(Default)]
struct Needs {
    policy_state: bool,
    bundle: bool,
}

fn needs(members: &[(&Value, &'static str)]) -> Needs {
    let mut needs = Needs::default();
    for (decision, _) in members {
        if decision
            .get("approval_id")
            .and_then(Value::as_str)
            .is_some_and(|id| !id.is_empty())
        {
            continue;
        }
        let source = decision.get("source").and_then(Value::as_str);
        needs.policy_state |= source.is_some() && !is_remote_policy_source(source);
        needs.bundle |= source == Some("policy-bundle");
    }
    needs
}

pub(crate) fn sync_state_payload(
    connection: &Connection,
    key: &str,
) -> rusqlite::Result<Option<String>> {
    Ok(connection
        .query_row(
            "select payload_json from sync_state where state_key = ?1",
            params![key],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

/// The integrity state shipped with the claim must still be the persisted one,
/// and the shipped key must be the key that state names.
fn policy_state_is_bound(
    connection: &Connection,
    evidence: &ClaimEvidence<'_>,
) -> rusqlite::Result<bool> {
    let Some(shipped) = evidence.integrity_state else {
        return Ok(false);
    };
    let Some(stored) = sync_state_payload(connection, POLICY_INTEGRITY_STATE_KEY)? else {
        return Ok(false);
    };
    match serde_json::from_str::<Value>(&stored) {
        Ok(stored) if &stored == shipped => {}
        _ => return Ok(false),
    }
    let Some(key) = evidence.integrity_key else {
        return Ok(true);
    };
    let Some(key_id) = evidence.integrity_key_id else {
        return Ok(false);
    };
    let digest = digest_bytes(key);
    let named_digest = key_id.rsplit(':').next().unwrap_or("");
    if named_digest.len() != KEY_ID_DIGEST_CHARS || !digest.starts_with(named_digest) {
        return Ok(false);
    }
    Ok(shipped
        .get("key_id")
        .and_then(Value::as_str)
        .is_none_or(|state_key_id| state_key_id == key_id))
}

pub(crate) fn cloud_workspace_id(connection: &Connection) -> rusqlite::Result<Option<String>> {
    let Some(stored) = sync_state_payload(connection, OAUTH_STATE_KEY)? else {
        return Ok(None);
    };
    Ok(serde_json::from_str::<Value>(&stored)
        .ok()
        .and_then(|payload| {
            payload
                .get("workspace_id")
                .and_then(Value::as_str)
                .filter(|id| !id.trim().is_empty())
                .map(str::to_owned)
        }))
}

pub(crate) fn local_device(connection: &Connection) -> rusqlite::Result<Option<(String, String)>> {
    connection
        .query_row(
            "select installation_id, device_label from guard_devices where device_key = ?1",
            params![LOCAL_DEVICE_KEY],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
}

/// This gate is inside the same native Snapshot transaction as the reads.
/// It selects only byte lengths and counts for the six fixed source rows and
/// one local device. A direct request cannot choose arbitrary keys or bypass
/// the budget by racing the caller's pre-dispatch compatibility selection.
fn snapshot_binding_budget(connection: &Connection) -> StoreResult<bool> {
    let (count, distinct, total, widest, invalid): (i64, i64, i64, i64, i64) = connection
        .query_row(
            "select count(*), count(distinct state_key), \
                coalesce(sum(length(cast(payload_json as blob))), 0), \
                coalesce(max(length(cast(payload_json as blob))), 0), \
                coalesce(sum(case when typeof(payload_json) = 'text' then 0 else 1 end), 0) \
         from sync_state where state_key in (?, ?, ?, ?, ?, ?)",
            rusqlite::params_from_iter(BUNDLE_STATE_KEYS.into_iter().chain([OAUTH_STATE_KEY])),
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )?;
    if count > BUNDLE_STATE_KEYS.len() as i64 + 1
        || count != distinct
        || total > CLAIM_SOURCE_TOTAL_BYTES
        || widest > CLAIM_SOURCE_ROW_BYTES
        || invalid != 0
    {
        return Ok(false);
    }
    let (count, widest, invalid): (i64, i64, i64) = connection.query_row(
        "select count(*), coalesce(max(length(cast(installation_id as blob)) + \
                                      length(cast(device_label as blob))), 0), \
                coalesce(sum(case when typeof(installation_id) = 'text' and \
                                       typeof(device_label) = 'text' then 0 else 1 end), 0) \
         from guard_devices where device_key = ?",
        [LOCAL_DEVICE_KEY],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    Ok(count <= 1 && widest <= CLAIM_BINDING_OUTPUT_BYTES as i64 && invalid == 0)
}

/// Gather the exact source binding in one read-only SQLite snapshot. This
/// reports only the five existing content digests, optional workspace, and
/// optional local-device identity. It does not validate or claim any allow.
pub(crate) fn snapshot_bundle_binding(connection: &Connection) -> StoreResult<Value> {
    if !snapshot_binding_budget(connection)? {
        return Err(StoreError::Invalid(CLAIM_BINDING_LIMIT));
    }
    let mut binding = ClaimEvidenceBindingV1::default();
    for key in BUNDLE_STATE_KEYS {
        binding
            .sync_state_sha256
            .insert(key.to_owned(), sync_state_digest(connection, key)?);
    }
    if let Some(stored) = sync_state_payload(connection, OAUTH_STATE_KEY)? {
        // The Python producer rejects malformed JSON rather than reading it
        // as absent. Keep that distinction; do not change the verifier's
        // existing matching rules below.
        let Ok(payload) = serde_json::from_str::<Value>(&stored) else {
            return value_error("policy_claim_binding_workspace_invalid_json");
        };
        let workspace = payload
            .get("workspace_id")
            .and_then(Value::as_str)
            .filter(|id| {
                !id.chars()
                    .all(|ch| ch.is_whitespace() || matches!(ch, '\u{001c}'..='\u{001f}'))
            });
        if workspace.is_some_and(|id| id.len() > CLAIM_BINDING_OUTPUT_BYTES) {
            return Err(StoreError::Invalid(CLAIM_BINDING_LIMIT));
        }
        binding.cloud_workspace_id = workspace.map(str::to_owned);
    }
    binding.device =
        local_device(connection)?.map(|(installation_id, device_label)| ClaimDeviceBindingV1 {
            installation_id,
            device_label,
        });
    let answer = serde_json::to_value(binding)
        .map_err(|_| StoreError::Invalid("native_guard_store_claim_binding_invalid"))?;
    // Bound the serialized native reply, not just the raw field widths.
    // The host separately bounds its ASCII-escaped binding and each complete
    // consuming request using that consumer's existing transport ceiling.
    if answer.to_string().len() > CLAIM_BINDING_OUTPUT_BYTES {
        return Err(StoreError::Invalid(CLAIM_BINDING_LIMIT));
    }
    Ok(answer)
}

fn sync_state_digest(connection: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
    Ok(sync_state_payload(connection, key)?.map(|text| digest_bytes(text.as_bytes())))
}

/// The bundle, its keyrings, its acceptance checkpoint, the workspace it is
/// validated for and the device its rows are materialized for must all be the
/// ones the shipped identities were derived from.
fn bundle_is_bound(
    connection: &Connection,
    binding: &ClaimEvidenceBindingV1,
) -> rusqlite::Result<bool> {
    for key in BUNDLE_STATE_KEYS {
        let Some(bound) = binding.sync_state_sha256.get(key) else {
            return Ok(false);
        };
        let current = sync_state_digest(connection, key)?;
        if current != *bound {
            return Ok(false);
        }
    }
    if cloud_workspace_id(connection)? != binding.cloud_workspace_id {
        return Ok(false);
    }
    let device = local_device(connection)?;
    let bound_device = binding
        .device
        .as_ref()
        .map(|device| (device.installation_id.clone(), device.device_label.clone()));
    Ok(device == bound_device)
}

/// `Ok(true)` only when every source the selected members' evidence was derived
/// from is unchanged. Must run inside the claim's write transaction.
pub fn evidence_is_bound(
    connection: &Connection,
    members: &[(&Value, &'static str)],
    evidence: &ClaimEvidence<'_>,
    binding: Option<&ClaimEvidenceBindingV1>,
) -> rusqlite::Result<bool> {
    let needs = needs(members);
    if !needs.policy_state && !needs.bundle {
        return Ok(true);
    }
    let Some(binding) = binding else {
        return Ok(false);
    };
    if needs.policy_state && !policy_state_is_bound(connection, evidence)? {
        return Ok(false);
    }
    if needs.bundle && !bundle_is_bound(connection, binding)? {
        return Ok(false);
    }
    Ok(true)
}
