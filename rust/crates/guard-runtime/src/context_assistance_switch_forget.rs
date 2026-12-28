//! Durable explicit full deletion owns the preparation lease. Its private
//! marker survives every data/selection boundary and cannot authorize startup.
use super::*;
use guard_context_assistance::{EvidenceCache, EvidenceGenerationStore, RuntimeError};

#[cfg(test)]
thread_local! { static AFTER_LEGACY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

pub(crate) struct DataRemoval {
    home: PathBuf,
    _lease: fs::File,
    intent: Vec<u8>,
}
impl DataRemoval {
    #[cfg(all(test, unix))]
    pub(crate) fn fail_next_after_legacy() {
        AFTER_LEGACY.with(|f| f.set(true));
    }
    /// Presence is sufficient to deny admission, even for corrupt or linked
    /// markers. Absence remains a read-only check and creates no namespace.
    pub(crate) fn check_clear(home: &Path) -> Result<(), RuntimeError> {
        match fs::symlink_metadata(home.join("cigar-erasure.json")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(RuntimeError::StorageRepairRequired),
        }
    }
    pub(crate) fn acquire(home: &Path) -> Result<Self, RuntimeError> {
        let lease = lifecycle::lease(home).map_err(data_error)?;
        let home = fs::canonicalize(home).map_err(|_| RuntimeError::StorageRepairRequired)?;
        let lock = WriteLock::acquire(&home).map_err(|_| RuntimeError::Busy)?;
        let intent = match lock
            .lifecycle_bytes(LifecycleFile::Erasure)
            .map_err(|_| RuntimeError::StorageRepairRequired)?
        {
            Some(bytes) => {
                // An explicit retry observes the prior intent instead of
                // replaying an unacknowledged publication or trusting JSON.
                lock.check_erasure_intent(&bytes)
                    .map_err(|_| RuntimeError::StorageRepairRequired)?;
                bytes
            }
            None => {
                let mut nonce = [0_u8; 16];
                getrandom::fill(&mut nonce).map_err(|_| RuntimeError::StorageRepairRequired)?;
                let bytes=serde_json::to_vec(&json!({"schema":"guard-cigar-full-erasure.v1","scope":"all_saved","request_id":hex::encode(nonce)})).map_err(|_| RuntimeError::StorageRepairRequired)?;
                lock.publish_lifecycle(LifecycleFile::Erasure, None, &bytes)
                    .map_err(|_| RuntimeError::StorageOutcomeUnknown)?;
                bytes
            }
        };
        Ok(Self {
            home,
            _lease: lease,
            intent,
        })
    }
    /// All paths converge here after SDK/cache owners have acknowledged close.
    /// No source/SDK path from a record is used as a filesystem destination.
    pub(crate) fn remove(self) -> Result<(), RuntimeError> {
        crate::policy_store::context_assistance_registry::picked::forget(&self.home)
            .map_err(|_| RuntimeError::StorageRepairRequired)?;
        self.remove_memory()
    }
    /// Deletes saved CIGAR memory but keeps the projects the user picked,
    /// which do not depend on the engine that wrote the memory.
    pub(crate) fn remove_memory(self) -> Result<(), RuntimeError> {
        if let Some(cache) = EvidenceCache::existing(&self.home)? {
            cache.forget_all()?;
        }
        #[cfg(test)]
        if AFTER_LEGACY.with(|f| f.replace(false)) {
            return Err(RuntimeError::StorageOutcomeUnknown);
        }
        EvidenceGenerationStore::forget_existing(&self.home)?;
        forget_cluster_transcripts(&self.home).map_err(|_| RuntimeError::StorageOutcomeUnknown)?;
        self.finish()
    }
    fn finish(self) -> Result<(), RuntimeError> {
        if EvidenceCache::existing(&self.home)?
            .is_some_and(|cache| cache.summary().map_or(true, |s| s.slots != 0))
            || EvidenceGenerationStore::existing(&self.home)?
                .is_some_and(|store| store.list().map_or(true, |s| !s.is_empty()))
        {
            return Err(RuntimeError::StorageRepairRequired);
        }
        let lock = WriteLock::acquire(&self.home).map_err(|_| RuntimeError::Busy)?;
        lock.complete_saved_erasure(&self.intent)
            .map_err(|_| RuntimeError::StorageRepairRequired)
    }
}
// A stable build must also clear transcripts left by an earlier alpha.
fn forget_cluster_transcripts(home: &Path) -> std::io::Result<()> {
    let lock = crate::resident_state::private_lock_file(&home.join(".cluster-draft.lock"), home)
        .map_err(std::io::Error::other)?;
    #[cfg(windows)]
    let (lock, _directory_binding) = lock;
    crate::resident_state::try_lock_exclusive_briefly(&lock)?;
    // Invalidate even a first edit that was queued before deletion.
    let mut generation = [0_u8; 32];
    getrandom::fill(&mut generation).map_err(|_| std::io::Error::other("draft generation"))?;
    crate::policy_store::persist_private_bytes(
        &home.join(".cluster-draft-generation"),
        &generation,
        32,
        "cluster_generation",
        home,
    )
    .map_err(std::io::Error::other)?;
    let dir = home.join("secrets");
    if !dir.try_exists()? {
        return Ok(());
    }
    crate::policy_store::validate_private_directory(&dir).map_err(std::io::Error::other)?;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(key) = name
            .to_str()
            .and_then(cluster_filename)
            .and_then(|s| {
                s.strip_prefix("cluster_round_v1_")
                    .or_else(|| s.strip_prefix("cluster_left_v2_"))
                    .or_else(|| s.strip_prefix("cluster_right_v2_"))
                    .or_else(|| s.strip_prefix("cluster_commit_v1_"))
                    .or_else(|| s.strip_prefix("cluster_draft_v1_"))
            })
            .and_then(|s| s.strip_suffix(".enc"))
        else {
            continue;
        };
        if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
            fs::remove_file(entry.path())?;
        }
    }
    #[cfg(unix)]
    fs::File::open(&dir)?.sync_all()?;
    Ok(())
}
// The private writer stages .<destination>.<pid>.<timestamp>.tmp.
fn cluster_filename(name: &str) -> Option<&str> {
    if !name.starts_with('.') {
        return Some(name);
    }
    let temporary = name.strip_prefix('.')?.strip_suffix(".tmp")?;
    let (base, stamp) = temporary.rsplit_once('.')?;
    if let Some((destination, pid)) = base.rsplit_once('.') {
        if pid.bytes().all(|b| b.is_ascii_digit())
            && pid.parse::<u32>().is_ok()
            && stamp.bytes().all(|b| b.is_ascii_digit())
            && stamp.parse::<u128>().is_ok()
        {
            return Some(destination);
        }
    }
    (stamp.len() == 32
        && stamp
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')))
    .then_some(base)
}

fn data_error(code: String) -> RuntimeError {
    if code.ends_with("_busy") {
        RuntimeError::Busy
    } else {
        RuntimeError::StorageRepairRequired
    }
}
