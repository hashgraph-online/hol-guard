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
        let entry = guard_secure_fs::read_stable(
            &self.path_for(secret_id),
            MAX_AUTHENTICATED_ENTRY_BYTES,
            false,
        )
        .ok()?;
        let payload = serde_json::from_slice(&entry.bytes).ok()?;
        if self.fernet_key.is_none() {
            let encoded =
                guard_secure_fs::read_stable(&self.key_path, MAX_VAULT_KEY_FILE_BYTES, false)
                    .ok()?;
            let key = b64url_decode(encoded.bytes.trim_ascii()).ok()?;
            if key.len() != FERNET_KEY_LEN {
                return None;
            }
            self.fernet_key = Some(key);
        }
        self.decrypt_fernet(&payload)
    }

    /// `set_secret` — Fernet-encrypt + atomic-write `{version,ciphertext}`.
    pub fn set_secret(&mut self, secret_id: &str, value: &str) -> std::io::Result<()> {
        self.ensure_ready()?;
        let payload = self.encrypt_fernet(value)?;
        let path = self.path_for(secret_id);
        self.atomic_write_bytes(&path, serde_json::to_string(&payload)?.as_bytes(), 0o600)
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
