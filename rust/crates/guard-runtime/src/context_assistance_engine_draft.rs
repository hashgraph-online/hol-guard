//! Dashboard only. Compare revisions under a private lock across processes.
//! Save plain text alone, never the previous recipients or project grants.
use super::*;
use crate::encrypted_secret_store::{random_bytes, EncryptedFileSecretStore};
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Edit {
    revision: String,
    message: String,
}

fn read(home: &Path, key: &str) -> Result<Edit, RuntimeError> {
    let mut store = EncryptedFileSecretStore::new(home);
    let bytes = crate::policy_store::read_private_file(
        &store.path_for(key),
        64 * 1024,
        "cluster_draft",
        home,
    )
    .map_err(|_| RuntimeError::TransportFailed)?;
    let Some(bytes) = bytes else {
        let generation = crate::policy_store::read_private_file(
            &home.join(".cluster-draft-generation"),
            32,
            "cluster_generation",
            home,
        )
        .map_err(|_| RuntimeError::TransportFailed)?;
        if generation.as_ref().is_some_and(|bytes| bytes.len() != 32) {
            return Err(RuntimeError::StorageRepairRequired);
        }
        return Ok(Edit {
            revision: hex::encode(
                Sha256::new()
                    .chain_update(key)
                    .chain_update(generation.unwrap_or_default())
                    .finalize(),
            ),
            message: String::new(),
        });
    };
    let raw = store
        .open_authenticated_bytes(&bytes)
        .ok_or(RuntimeError::TransportFailed)?;
    let (scope, draft): (String, Edit) =
        serde_json::from_str(&raw).map_err(|_| RuntimeError::TransportFailed)?;
    if scope != key {
        return Err(RuntimeError::ScopeDenied);
    }
    Ok(draft)
}

fn locked<T>(
    home: &Path,
    run: impl FnOnce() -> Result<T, RuntimeError>,
) -> Result<T, RuntimeError> {
    let lock = crate::resident_state::private_lock_file(&home.join(".cluster-draft.lock"), home)
        .map_err(|_| RuntimeError::TransportFailed)?;
    #[cfg(windows)]
    let (lock, _directory_binding) = lock;
    crate::resident_state::try_lock_exclusive_briefly(&lock)
        .map_err(|_| RuntimeError::ContextStale)?;

    crate::policy_store::context_assistance_registry::switching::DataRemoval::check_clear(home)?;
    run()
}

fn persist(home: &Path, key: &str, value: &Value, limit: u64) -> Result<(), RuntimeError> {
    let mut store = EncryptedFileSecretStore::new(home);
    let path = store.path_for(key);
    crate::resident_state::ensure_private_directory_under(
        path.parent().ok_or(RuntimeError::TransportFailed)?,
        home,
        true,
    )
    .map_err(|_| RuntimeError::TransportFailed)?;
    let bytes = store
        .seal_authenticated_bytes(&value.to_string())
        .map_err(|_| RuntimeError::TransportFailed)?;
    crate::policy_store::persist_private_bytes(&path, &bytes, limit, "cluster_record", home)
        .map_err(|_| RuntimeError::TransportFailed)
}

fn stored(home: &Path, key: &str) -> Result<Value, RuntimeError> {
    let mut store = EncryptedFileSecretStore::new(home);
    let Some(bytes) = crate::policy_store::read_private_file(
        &store.path_for(key),
        512 * 1024,
        "cluster_round",
        home,
    )
    .map_err(|_| RuntimeError::TransportFailed)?
    else {
        return Ok(Value::Null);
    };
    let raw = store
        .open_authenticated_bytes(&bytes)
        .ok_or(RuntimeError::TransportFailed)?;
    serde_json::from_str(&raw).map_err(|_| RuntimeError::TransportFailed)
}

pub(super) fn transcript(home: &Path, key: &str) -> Result<Value, RuntimeError> {
    locked(home, || round(home, key))
}

fn pointer(key: &str) -> String {
    key.replacen("cluster_round_v1_", "cluster_commit_v1_", 1)
}

fn slot(key: &str, side: bool) -> String {
    let prefix = if side {
        "cluster_right_v2_"
    } else {
        "cluster_left_v2_"
    };
    key.replacen("cluster_round_v1_", prefix, 1)
}

// Finish any interrupted directory sync before trusting a visible pointer,
// including after a process restart. Only ever read the legacy file.
fn active(home: &Path, key: &str) -> Result<Option<bool>, RuntimeError> {
    let marker = stored(home, &pointer(key))?;
    if marker.is_null() {
        return Ok(None);
    }
    #[cfg(unix)]
    std::fs::File::open(home.join("secrets"))
        .and_then(|directory| directory.sync_all())
        .map_err(|_| RuntimeError::StorageRepairRequired)?;
    marker
        .as_bool()
        .map(Some)
        .ok_or(RuntimeError::StorageRepairRequired)
}

fn round(home: &Path, key: &str) -> Result<Value, RuntimeError> {
    let Some(side) = active(home, key)? else {
        return stored(home, key);
    };
    let value = stored(home, &slot(key, side))?;
    if !value.is_object() {
        return Err(RuntimeError::StorageRepairRequired);
    }
    Ok(value)
}

// Two full-size slots keep a failed candidate out of the current transcript.
// A pointer replacement must itself pass the durability barrier before wake.
fn publish(home: &Path, key: &str, candidate: &Value) -> Result<(), RuntimeError> {
    let next = !active(home, key)?.unwrap_or(true);
    persist(home, &slot(key, next), candidate, 512 * 1024)?;
    let marker = pointer(key);
    let value = Value::Bool(next);
    if let Err(error) = persist(home, &marker, &value, 4096) {
        if active(home, key)? != Some(next) {
            return Err(error);
        }
        // Repeat the full private write so every platform must complete
        // its native replacement protocol before returning success.
        persist(home, &marker, &value, 4096).map_err(|_| RuntimeError::StorageRepairRequired)?;
    }
    Ok(())
}

// A prepared transcript is never evidence of delivery.
// Settle a previous interrupted cleanup before replacing its receipt.
pub(super) fn save_round(
    home: &Path,
    key: &str,
    mut record: Value,
    initial: bool,
) -> Result<Option<(String, String)>, RuntimeError> {
    locked(home, || {
        let prior = round(home, key)?;
        let mut accepted = None;
        if initial {
            if let Some((expected, revision)) = receipt(&record) {
                let network = record["network"]
                    .as_str()
                    .ok_or(RuntimeError::ScopeDenied)?;
                let device = record["device"].as_str().ok_or(RuntimeError::ScopeDenied)?;
                if scope(home, network, device)? != expected {
                    return Err(RuntimeError::ContextStale);
                }
                let (current, _) = recover(home, network, expected)?;
                if current.revision != revision || record["thread"]["message"] != current.message {
                    return Err(RuntimeError::ContextStale);
                }
                accepted = Some((expected.to_owned(), read(home, expected)?.revision));
            }
        }
        if prior["accepted"] != record["accepted"] {
            if let Some((scope, rev)) = receipt(&prior) {
                if read(home, scope)?.revision == rev {
                    write(home, scope, "")?;
                }
            }
        }
        if accepted.is_some() {
            record["retry_revision"] = json!(hex::encode(random_bytes(32)));
            record["pending"] = json!(accepted);
            record["accepted"] = Value::Null;
        }
        publish(home, key, &record)?;
        Ok(accepted)
    })
}

fn receipt(record: &Value) -> Option<(&str, &str)> {
    Some((
        record["accepted"][0].as_str()?,
        record["accepted"][1].as_str()?,
    ))
}

fn recover(home: &Path, network: &str, key: &str) -> Result<(Edit, bool), RuntimeError> {
    let mut draft = read(home, key)?;
    if !draft.message.is_empty() {
        let record = round(home, &thread::record_key(network))?;
        if record["pending"] == json!([key, draft.revision]) {
            // Reject pre-send edits but keep the original revision on disk so
            // the first durable reply can still retire this exact draft.
            draft.revision = record["retry_revision"]
                .as_str()
                .ok_or(RuntimeError::StorageRepairRequired)?
                .to_owned();
            return Ok((draft, true));
        }
        if receipt(&record) == Some((key, draft.revision.as_str())) {
            draft.revision = write(home, key, "")?;
            draft.message.clear();
        }
    }
    Ok((draft, false))
}

fn write(home: &Path, key: &str, message: &str) -> Result<String, RuntimeError> {
    if message.encode_utf16().count() > 4096 {
        return Err(RuntimeError::RequestInvalid);
    }
    // Keep a fresh revision even on discard to reject late writes from another tab.
    let revision = hex::encode(random_bytes(32));
    let record = json!([key, {"revision": revision, "message": message}]);
    persist(home, key, &record, 64 * 1024)?;
    Ok(revision)
}

fn scope(home: &Path, network: &str, device: &str) -> Result<String, RuntimeError> {
    crate::agent_network_local::draft_scope(home, network, device).ok_or(RuntimeError::ScopeDenied)
}

pub(super) fn checked(
    home: &Path,
    network: &str,
    device: &str,
    revision: &str,
    message: &str,
) -> Result<(String, String), RuntimeError> {
    let key = scope(home, network, device)?;
    locked(home, || {
        let (draft, _) = recover(home, network, &key)?;
        if draft.revision != revision || draft.message != message {
            return Err(RuntimeError::ContextStale);
        }
        Ok((key, draft.revision))
    })
}

pub(crate) fn access(
    home: &Path,
    network: &str,
    device: &str,
    update: Option<Edit>,
) -> Result<Value, RuntimeError> {
    locked(home, || {
        let key = scope(home, network, device)?;
        let (draft, unconfirmed) = recover(home, network, &key)?;
        if let Some(edit) = update {
            if edit.revision != draft.revision {
                return Err(RuntimeError::ContextStale);
            }
            return Ok(json!({"revision":write(home,&key,&edit.message)?}));
        }
        Ok(json!({"revision":draft.revision, "message":draft.message,"unconfirmed":unconfirmed}))
    })
}
