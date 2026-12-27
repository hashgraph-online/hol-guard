//! A protected policy write using the daemon's authenticated file vault.

use std::fs;
use std::path::Path;
use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::encrypted_secret_store::EncryptedFileSecretStore;
use crate::policy_integrity_resolver::{
    build_scoped_secret_ref, existing_vault_material, finalization_state,
    normalize_policy_integrity_control_state, POLICY_INTEGRITY_CONTROL_REF,
    POLICY_INTEGRITY_CONTROL_VERSION, POLICY_INTEGRITY_STATE_KEY,
};

pub(super) struct VaultGeneration {
    vault: EncryptedFileSecretStore,
    control_ref: String,
    key: Zeroizing<Vec<u8>>,
    key_id: String,
    current: i64,
    next: i64,
    pending: Value,
    cache_marker: String,
}

impl VaultGeneration {
    /// Run under the generation lock. Use the file vault only if the write
    /// would start from an already protected generation. The shared policy
    /// store still provisions keys, reconciles pending writes and runs cutover.
    pub(super) fn prepare(home: &Path, database: &Path, lookup_key: &str) -> Option<Self> {
        if !private_location(home, true) || !private_location(database, false) {
            return None;
        }
        let home = crate::grok_executable_paths::strip_verbatim(home.canonicalize().ok()?);
        let material = existing_vault_material(&home)?;
        let key = Zeroizing::new(material.raw_key);
        if material.key_id != lookup_key {
            return None;
        }
        let verifier = crate::policy_store::read_verifier_key(&home.join("native-runtime")).ok()?;
        if !crate::resident_transport::constant_time_eq(
            &verifier,
            &guard_policy_snapshot::derive_verifier_key(&key),
        ) {
            return None;
        }

        let mut vault = EncryptedFileSecretStore::new(&home);
        let control_ref = build_scoped_secret_ref(POLICY_INTEGRITY_CONTROL_REF, &home);
        let current = read_control(&mut vault, &control_ref)?;
        if current["cutover_complete"] != true || !current["pending_generation"].is_null() {
            return None;
        }
        let current = current["generation"].as_i64()?;
        let next = current.checked_add(1)?;
        let cache_marker = protected_file_vault(database, lookup_key, current)?;

        Some(Self {
            vault,
            control_ref,
            key,
            key_id: material.key_id,
            current,
            next,
            cache_marker,
            pending: json!({
                "version": POLICY_INTEGRITY_CONTROL_VERSION,
                "cutover_complete": true,
                "generation": current,
                "pending_generation": next,
            }),
        })
    }

    pub(super) fn cache_marker(&self) -> &str {
        &self.cache_marker
    }

    pub(super) fn begin(&mut self) -> Option<Map<String, Value>> {
        self.vault
            .set_secret(&self.control_ref, &self.pending.to_string())
            .ok()?;
        Some(Map::from_iter([
            ("current_generation".to_owned(), json!(self.current)),
            ("integrity_key_id".to_owned(), json!(self.key_id)),
            (
                "integrity_key_b64".to_owned(),
                json!(Base64UrlUnpadded::encode_string(&self.key)),
            ),
        ]))
    }

    pub(super) fn finalize(mut self, proposed: &Value) -> Option<()> {
        let current = read_control(&mut self.vault, &self.control_ref)?;
        let next = finalization_state(Some(&current), proposed)?;
        if next["generation"].as_i64() != Some(self.next)
            || !next["pending_generation"].is_null()
            || next["cutover_complete"] != true
        {
            return None;
        }
        // A reader can reconcile the marker while this writer still holds its
        // lock. Before the row commit it sees the previous generation; after
        // the commit it sees the new one. Preserve any other live state.
        if current == next {
            return Some(());
        }
        let restored_previous = current["generation"].as_i64() == Some(self.current)
            && current["pending_generation"].is_null()
            && current["cutover_complete"] == true;
        if current != self.pending && !restored_previous {
            return None;
        }
        self.vault
            .set_secret(&self.control_ref, &next.to_string())
            .ok()
    }
}

fn read_control(vault: &mut EncryptedFileSecretStore, control_ref: &str) -> Option<Value> {
    let control = vault.get_existing_authenticated(control_ref)?;
    normalize_policy_integrity_control_state(&serde_json::from_str(&control).ok()?)
}

fn private_location(path: &Path, directory: bool) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return false;
        }
    }
    if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    }
}

fn protected_file_vault(database: &Path, key_id: &str, generation: i64) -> Option<String> {
    let connection =
        Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    connection.busy_timeout(Duration::ZERO).ok()?;
    let payload: String = connection
        .query_row(
            "select payload_json from sync_state where state_key = ?1",
            [POLICY_INTEGRITY_STATE_KEY],
            |row| row.get(0),
        )
        .ok()?;
    let state: Value = serde_json::from_str(&payload).ok()?;
    // Linux reports the configured primary, even when the authenticated
    // preference marker checked by prepare selects the file vault.
    let backend = state["backend"].as_str()?;
    if backend != "encrypted-file" && !(cfg!(target_os = "linux") && backend == "system-keyring") {
        return None;
    }
    (state
        == json!({
            "mode": "protected",
            "enforcement": "enforce",
            "backend": backend,
            "cutover_complete": true,
            "degraded_reasons": [],
            "generation": generation,
            "key_id": key_id,
        }))
    .then_some(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finalization_preserves_the_generation_recovered_by_a_reader() {
        let home = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        crate::resident_state::protect_windows_private_path(home.path(), true, home.path())
            .unwrap();
        let state = |generation, pending| {
            json!({
                "version": POLICY_INTEGRITY_CONTROL_VERSION,
                "cutover_complete": true,
                "generation": generation,
                "pending_generation": pending,
            })
        };
        let proposed = state(8, None);
        for (live, accepted) in [
            (proposed.clone(), true),
            (state(7, None), true),
            (state(7, Some(9)), false),
            (state(9, None), false),
        ] {
            let mut vault = EncryptedFileSecretStore::new(home.path());
            let control_ref = "test-control";
            vault.set_secret(control_ref, &live.to_string()).unwrap();
            let write = VaultGeneration {
                vault,
                control_ref: control_ref.to_owned(),
                key: Zeroizing::new(vec![7; 32]),
                key_id: "test-key".to_owned(),
                current: 7,
                next: 8,
                pending: state(7, Some(8)),
                cache_marker: String::new(),
            };
            assert_eq!(write.finalize(&proposed).is_some(), accepted);
            let mut vault = EncryptedFileSecretStore::new(home.path());
            let expected = if accepted { proposed.clone() } else { live };
            assert_eq!(read_control(&mut vault, control_ref), Some(expected));
        }
    }
}
