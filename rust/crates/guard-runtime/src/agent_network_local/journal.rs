//! The daemon and resident have different process mutexes. Compare the exact
//! encrypted snapshot under a shared file lock before every atomic replacement.
//! Never hold the file lock over a worker call, a relay request or user review.
use super::*;
use crate::encrypted_secret_store::EncryptedFileSecretStore;

const WRITE_FAILED: &str = "network_state_write_failed";
const CHANGED: &str = "network_state_changed";
const MAX_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum Revision {
    #[default]
    Unavailable,
    Absent,
    Present([u8; 32]),
}

fn revision(bytes: &[u8]) -> Revision {
    Revision::Present(Sha256::digest(bytes).into())
}

fn read(home: &Path, path: &Path) -> Result<Option<Vec<u8>>, &'static str> {
    let strict = || {
        crate::policy_store::read_private_file(path, MAX_BYTES, "network_state", home)
            .map_err(|_| "network_state_read_failed")
    };
    let result = strict();
    #[cfg(windows)]
    if result.is_err() {
        // Previous atomic replacements inherited the parent ACL. Only
        // seal a single-link file with verified private grants on a held handle.
        let invalid = "network_state_read_failed";
        let parent = crate::resident_state::bind_windows_existing_directory(
            path.parent().ok_or(invalid)?,
            home,
        )
        .map_err(|_| invalid)?;
        // A competing reader may already have protected this file. Only
        // the new strict read can establish success, never the repair call.
        let _repair = parent.protect_inherited_file(path.file_name().ok_or(invalid)?);
        #[cfg(test)]
        if let Err(error) = _repair {
            eprintln!("journal protection attempt: {error}");
        }
        drop(parent);
        return strict()?.map(Some).ok_or(invalid);
    }
    result
}

pub(super) fn load(home: &Path) -> State {
    let mut store = EncryptedFileSecretStore::new(home);
    let bytes = match read(home, &store.path_for(SECRET_ID)) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return core::fresh(),
        Err(_) => {
            let state = core::recovery_state("local_state_unreadable");
            state.revision.set(Revision::Unavailable);
            return state;
        }
    };
    let state = store
        .open_authenticated_bytes(&bytes)
        .map(core::decode)
        .unwrap_or_else(|| core::recovery_state("local_state_unreadable"));
    state.revision.set(revision(&bytes));
    state
}

pub(super) fn commit(home: &Path, state: &State, encoded: &str) -> Result<(), &'static str> {
    let expected = state.revision.get();
    if expected == Revision::Unavailable {
        return Err(CHANGED);
    }
    let lock_path = home.join(".agent-network-state.lock");
    let lock =
        crate::resident_state::private_lock_file(&lock_path, home).map_err(|_| WRITE_FAILED)?;
    #[cfg(windows)]
    let (lock, _directory_binding) = lock;
    crate::resident_state::try_lock_exclusive_briefly(&lock).map_err(|_| "network_state_busy")?;
    let mut store = EncryptedFileSecretStore::new(home);
    let path = store.path_for(SECRET_ID);
    crate::resident_state::ensure_private_directory_under(
        path.parent().ok_or(WRITE_FAILED)?,
        home,
        true,
    )
    .map_err(|_| WRITE_FAILED)?;
    let current = read(home, &path)?;
    if expected != current.as_deref().map_or(Revision::Absent, revision) {
        return Err(CHANGED);
    }
    if let Some(snapshot) = current {
        // Do not initialize a replacement key over an existing journal when
        // the original key has disappeared or changed since the initial read.
        let _verified = Zeroizing::new(
            store
                .open_authenticated_bytes(&snapshot)
                .ok_or("network_recovery_required")?,
        );
    }
    let bytes = store
        .seal_authenticated_bytes(encoded)
        .map_err(|_| WRITE_FAILED)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("network_state_too_large");
    }
    crate::policy_store::persist_private_bytes(&path, &bytes, MAX_BYTES, "network_state", home)
        .map_err(|_| WRITE_FAILED)?;
    // Admission saves the destination and then the completed receipt. A clone
    // taken before this commit must retain its own independent revision.
    state.revision.set(revision(&bytes));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_network_local::core::save;

    #[cfg(windows)]
    #[test]
    fn inherited_journal_is_protected_without_replacing_ciphertext() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let original = core::fresh();
        let mut store = EncryptedFileSecretStore::new(home);
        let path = store.path_for(SECRET_ID);
        crate::resident_state::ensure_private_directory_under(path.parent().unwrap(), home, true)
            .unwrap();
        let bytes = store
            .seal_authenticated_bytes(&serde_json::to_string(&original).unwrap())
            .unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let strict =
            || crate::policy_store::read_private_file(&path, MAX_BYTES, "network_state", home);
        assert!(strict().is_err());
        let restored = load(home);
        assert_eq!(strict().unwrap().unwrap(), bytes);
        assert!(!restored.recovery.required);
        // Model a second reader holding the pre-repair observation. A
        // protected file cannot be repaired twice but must remain readable.
        let parent =
            crate::resident_state::bind_windows_existing_directory(path.parent().unwrap(), home)
                .unwrap();
        assert!(parent
            .protect_inherited_file(path.file_name().unwrap())
            .is_err());
        drop(parent);
        assert_eq!(
            read(home, &path).unwrap().as_deref(),
            Some(bytes.as_slice())
        );
        assert_eq!(restored.device_key_id, original.device_key_id);
        save(home, &restored).unwrap();
        assert_eq!(load(home).device_key_id, original.device_key_id);
    }

    #[cfg(windows)]
    #[test]
    fn journal_repair_refuses_multiple_links() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let path = EncryptedFileSecretStore::new(home).path_for(SECRET_ID);
        crate::resident_state::ensure_private_directory_under(path.parent().unwrap(), home, true)
            .unwrap();
        std::fs::write(&path, b"unchanged").unwrap();
        std::fs::hard_link(&path, home.join("alias")).unwrap();
        assert!(read(home, &path).is_err());
        assert!(
            crate::policy_store::read_private_file(&path, MAX_BYTES, "network_state", home)
                .is_err()
        );
        assert_eq!(std::fs::read(path).unwrap(), b"unchanged");
    }

    #[test]
    fn first_writer_and_each_admission_save_fence_independent_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let writer = load(home);
        let contender = load(home);
        save(home, &writer).unwrap();
        assert_eq!(save(home, &contender), Err(CHANGED));
        let copy = writer.clone();
        let previous = load(home);
        // Even an identical plaintext rewrite must invalidate stale revisions.
        save(home, &writer).unwrap();
        assert_eq!(save(home, &copy), Err(CHANGED));
        assert_eq!(save(home, &previous), Err(CHANGED));
        assert_eq!(load(home).device_key_id, writer.device_key_id);
        assert!(serde_json::to_value(&writer)
            .unwrap()
            .get("revision")
            .is_none());
    }

    #[test]
    fn stale_recovery_cannot_reset_a_repaired_journal() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let mut store = EncryptedFileSecretStore::new(home);
        store.set_secret(SECRET_ID, "invalid").unwrap();
        let mut stale = load(home);
        assert!(stale.recovery.required);
        let mut repaired = load(home);
        repaired.recovery.required = false;
        save(home, &repaired).unwrap();
        stale.recovery.required = false;
        assert_eq!(save(home, &stale), Err(CHANGED));
        assert_eq!(load(home).device_key_id, repaired.device_key_id);
    }

    #[test]
    fn lost_key_preserves_the_existing_encrypted_journal() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let state = load(home);
        save(home, &state).unwrap();
        let path = EncryptedFileSecretStore::new(home).path_for(SECRET_ID);
        let original = std::fs::read(&path).unwrap();
        let key = home.join("secrets/key.bin");
        let backup = home.join("key-backup");
        std::fs::rename(&key, &backup).unwrap();
        assert_eq!(save(home, &state), Err("network_recovery_required"));
        assert!(load(home).recovery.required);
        assert!(!key.exists());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        std::fs::rename(backup, key).unwrap();
        assert_eq!(load(home).device_key_id, state.device_key_id);
    }

    #[test]
    fn simultaneous_writers_commit_only_one_snapshot_without_a_process_mutex() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        save(home, &load(home)).unwrap();
        let barrier = std::sync::Barrier::new(2);
        let write = |marker: &'static str| {
            let mut state = load(home);
            state.recovery.reason_code = Some(marker.into());
            barrier.wait();
            (marker, save(home, &state))
        };
        let results = std::thread::scope(|scope| {
            let first = scope.spawn(|| write("resident"));
            let second = scope.spawn(|| write("daemon"));
            [first.join().unwrap(), second.join().unwrap()]
        });
        let winners: Vec<_> = results
            .iter()
            .filter(|(_, result)| result.is_ok())
            .collect();
        assert_eq!(winners.len(), 1, "{results:?}");
        assert_eq!(
            load(home).recovery.reason_code.as_deref(),
            Some(winners[0].0)
        );
    }
}
