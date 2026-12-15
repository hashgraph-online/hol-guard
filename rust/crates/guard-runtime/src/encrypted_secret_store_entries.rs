use std::fs;

use serde_json::Value;

use super::{b64url_decode, EncryptedFileSecretStore, FERNET_KEY_LEN};

// The read-only policy resolver loads only signing keys and preference markers.
const MAX_AUTHENTICATED_ENTRY_BYTES: usize = 4 * 1024;
const MAX_VAULT_KEY_FILE_BYTES: usize = 1024;

#[allow(dead_code)]
impl EncryptedFileSecretStore {
    /// A failed decrypt or unreadable path is not evidence that a key is absent.
    pub(crate) fn entry_is_absent(&self, secret_id: &str) -> bool {
        self.path_for(secret_id)
            .symlink_metadata()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    }

    /// `get_secret` — decrypt `fernet-v1`, else legacy keystream → re-encrypt
    /// as fernet and return.
    pub fn get_secret(&mut self, secret_id: &str) -> Option<String> {
        self.ensure_ready().ok()?;
        let path = self.path_for(secret_id);
        if !path.exists() {
            return None;
        }
        let payload: Value = serde_json::from_str(&fs::read_to_string(&path).ok()?).ok()?;
        if !payload.is_object() {
            return None;
        }
        if let Some(v) = self.decrypt_fernet(&payload) {
            return Some(v);
        }
        let legacy = self.decrypt_legacy_payload(&payload)?;
        let _ = self.set_secret(secret_id, &legacy);
        Some(legacy)
    }

    /// Read an authenticated vault value without creating or upgrading files.
    pub(crate) fn get_existing_authenticated(&mut self, secret_id: &str) -> Option<String> {
        self.read_existing_bounded(secret_id, false)
    }

    /// Detect an existing modern or legacy key before minting a replacement.
    /// Ordinary reads can still upgrade legacy entries when they use the key.
    pub(crate) fn get_existing_for_mint(&mut self, secret_id: &str) -> Option<String> {
        self.read_existing_bounded(secret_id, true)
    }

    fn read_existing_bounded(&mut self, secret_id: &str, allow_legacy: bool) -> Option<String> {
        #[cfg(windows)]
        let base_dir = self.base_dir.clone();
        #[cfg(windows)]
        let directory = guard_runtime_windows_process::bind_readonly_directory(base_dir.parent()?)
            .ok()?
            .into_readonly_private_child(base_dir.file_name()?)
            .ok()?;
        #[cfg(windows)]
        let read = |path: &std::path::Path, limit| {
            if path.parent()? != base_dir.as_path() {
                return None;
            }
            read_private_vault_file(&directory, path.file_name()?, limit)
        };
        #[cfg(not(windows))]
        let read = |path: &std::path::Path, limit| {
            guard_secure_fs::read_stable(path, limit, false)
                .ok()
                .map(|entry| entry.bytes)
        };

        let entry = read(&self.path_for(secret_id), MAX_AUTHENTICATED_ENTRY_BYTES)?;
        // The Windows vault key must still pass the current handle and ACL checks.
        let payload = self.open_snapshot(&entry, cfg!(windows), |path| {
            read(path, MAX_VAULT_KEY_FILE_BYTES)
        })?;
        self.decrypt_fernet(&payload).or_else(|| {
            if allow_legacy {
                self.decrypt_legacy_payload(&payload)
            } else {
                None
            }
        })
    }

    /// Authenticate exactly the snapshot the caller read, without reopening the path.
    pub(crate) fn open_authenticated_bytes(&mut self, bytes: &[u8]) -> Option<String> {
        let payload = self.open_snapshot(bytes, false, |path| fs::read(path).ok())?;
        self.decrypt_fernet(&payload)
    }

    fn open_snapshot(
        &mut self,
        bytes: &[u8],
        recheck_key: bool,
        read_key: impl FnOnce(&std::path::Path) -> Option<Vec<u8>>,
    ) -> Option<Value> {
        let payload = serde_json::from_slice(bytes).ok()?;
        if recheck_key || self.fernet_key.is_none() {
            let encoded = read_key(&self.key_path)?;
            let key = b64url_decode(encoded.trim_ascii()).ok()?;
            if key.len() != FERNET_KEY_LEN {
                return None;
            }
            self.fernet_key = Some(key);
        }
        Some(payload)
    }

    /// `set_secret` — Fernet-encrypt + atomic-write `{version,ciphertext}`.
    pub fn set_secret(&mut self, secret_id: &str, value: &str) -> std::io::Result<()> {
        let bytes = self.seal_authenticated_bytes(value)?;
        let path = self.path_for(secret_id);
        self.atomic_write_bytes(&path, &bytes, 0o600)
    }

    pub(crate) fn seal_authenticated_bytes(&mut self, value: &str) -> std::io::Result<Vec<u8>> {
        self.ensure_ready()?;
        Ok(serde_json::to_vec(&self.encrypt_fernet(value)?)?)
    }

    /// `delete_secret`.
    pub fn delete_secret(&mut self, secret_id: &str) {
        if self.ensure_ready().is_err() {
            return;
        }
        let path = self.path_for(secret_id);
        if path.exists() {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(windows)]
fn read_private_vault_file(
    directory: &guard_runtime_windows_process::PrivateDirectoryBinding,
    name: &std::ffi::OsStr,
    limit: usize,
) -> Option<Vec<u8>> {
    use std::io::Read;

    let file = directory.open_readonly_private_file(name).ok()?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= limit).then_some(bytes)
}

#[cfg(all(test, windows))]
#[path = "encrypted_secret_store_windows_tests.rs"]
mod windows_tests;
