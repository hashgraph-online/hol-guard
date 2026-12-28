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
        return Ok(Edit {
            revision: hex::encode(Sha256::digest(key)),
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

pub(super) fn replace(
    home: &Path,
    key: &str,
    revision: &str,
    message: &str,
) -> Result<String, RuntimeError> {
    let lock = crate::resident_state::private_lock_file(&home.join(".cluster-draft.lock"), home)
        .map_err(|_| RuntimeError::TransportFailed)?;
    #[cfg(windows)]
    let (lock, _directory_binding) = lock;
    crate::resident_state::try_lock_exclusive_briefly(&lock)
        .map_err(|_| RuntimeError::ContextStale)?;
    if read(home, key)?.revision != revision {
        return Err(RuntimeError::ContextStale);
    }
    if message.encode_utf16().count() > 4096 {
        return Err(RuntimeError::RequestInvalid);
    }
    // Keep a fresh revision even on discard to reject late writes from another tab.
    let revision = hex::encode(random_bytes(32));
    let record = json!([key, {"revision": revision, "message": message}]);
    EncryptedFileSecretStore::new(home)
        .set_secret(key, &record.to_string())
        .map_err(|_| RuntimeError::TransportFailed)?;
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
    let draft = read(home, &key)?;
    if draft.revision != revision || draft.message != message {
        return Err(RuntimeError::ContextStale);
    }
    Ok((key, draft.revision))
}

pub(crate) fn access(
    home: &Path,
    network: &str,
    device: &str,
    update: Option<Edit>,
) -> Result<Value, RuntimeError> {
    let key = scope(home, network, device)?;
    if let Some(edit) = update {
        return Ok(json!({"revision":replace(home,&key,&edit.revision,&edit.message)?}));
    }
    let draft = read(home, &key)?;
    Ok(json!({"revision":draft.revision, "message":draft.message}))
}
