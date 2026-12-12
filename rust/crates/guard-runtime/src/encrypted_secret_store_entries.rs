use std::fs;

use serde_json::Value;

use super::{b64url_decode, EncryptedFileSecretStore, FERNET_KEY_LEN};

#[allow(dead_code)]
impl EncryptedFileSecretStore {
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
        self.open_authenticated_bytes(&fs::read(self.path_for(secret_id)).ok()?)
    }

    /// Authenticate exactly the snapshot the caller read, without reopening the path.
    pub(crate) fn open_authenticated_bytes(&mut self, bytes: &[u8]) -> Option<String> {
        let payload = serde_json::from_slice(bytes).ok()?;
        if self.fernet_key.is_none() {
            let encoded = fs::read(&self.key_path).ok()?;
            let key = b64url_decode(encoded.trim_ascii()).ok()?;
            if key.len() != FERNET_KEY_LEN {
                return None;
            }
            self.fernet_key = Some(key);
        }
        self.decrypt_fernet(&payload)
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
