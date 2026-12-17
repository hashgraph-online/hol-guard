//! Where records live: `<guard home>/journal/v1/sessions/<digest>/<call>/`.
//!
//! Every directory is owner-only. A call is written into a staging
//! directory and renamed into place only once its record is complete, so a
//! reader never sees half a call. Session directories are named by a digest
//! of the session id; the id itself is not stored.
//!
//! Every writer and every restore holds a shared lock on the journal's lock
//! file for as long as it uses kept records. Expiry runs only when it can
//! take that lock exclusively, so it never removes a record a run or a
//! restore is still using, and any staging directory it finds then belongs
//! to a writer that is gone.

use std::collections::HashSet;
use std::fs::{self, DirBuilder, File};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

pub use crate::locks::Pin;
pub(crate) use crate::locks::{RestoreGate, Sweep};
use crate::record::{encode, is_call_id, is_digest, CallRecord, Kept, Origin, Prior, CALL_SCHEMA};
use crate::{unavailable, JournalError, Result};

const RECORD: &str = "record.json";
const BLOBS: &str = "blobs";
const STAGING_PREFIX: &str = ".staging-";
const LOCK: &str = "lock";
const RESTORE_LOCK: &str = "restore.lock";
const RECORD_SCRATCH: &str = ".record.json.new";

/// An opened journal.
#[derive(Clone, Debug)]
pub struct Journal {
    sessions: PathBuf,
    lock: PathBuf,
    restore_lock: PathBuf,
}

/// One session's calls, oldest first.
#[derive(Clone, Debug)]
pub struct Session {
    pub digest: String,
    pub calls: Vec<CallRecord>,
}

impl Journal {
    /// Opens, creating if needed, the journal under a Guard home.
    pub fn open(guard_home: &Path) -> Result<Journal> {
        let mut path = guard_home.to_path_buf();
        for part in ["journal", "v1", "sessions"] {
            path.push(part);
            owner_only_dir(&path)?;
        }
        let lock = path.with_file_name(LOCK);
        let restore_lock = path.with_file_name(RESTORE_LOCK);
        Ok(Journal {
            sessions: path,
            lock,
            restore_lock,
        })
    }

    /// Holds every other restore, in this process or another, off until it
    /// is dropped. A restore holds it from planning through its last write,
    /// so a second restore plans against, and keeps, what the first wrote.
    pub(crate) fn restore_gate(&self) -> Result<RestoreGate> {
        RestoreGate::take(&self.restore_lock)
    }

    /// Holds expiry off until the pin is dropped. A command that writes
    /// several records of one group holds a pin from before the first until
    /// after the last, so expiry never removes one member before the rest
    /// exist.
    pub fn pin(&self) -> Result<Pin> {
        Pin::take(&self.lock)
    }

    /// The exclusive hold expiry needs, or `None` while a run or a restore
    /// holds a pin.
    pub(crate) fn try_sweep(&self) -> Result<Option<Sweep>> {
        Sweep::try_take(&self.lock)
    }

    /// Removes the staging directories of writers that are gone. Only a
    /// [`Sweep`] proves no writer is live, so it is required.
    pub(crate) fn remove_staging(&self, _sweep: &Sweep) -> Result<usize> {
        let mut removed = 0;
        for entry in fs::read_dir(&self.sessions).map_err(unavailable("cannot read the journal"))? {
            let entry = entry.map_err(unavailable("cannot read the journal"))?;
            let Some(digest) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !is_digest(&digest) {
                continue;
            }
            let session = self.sessions.join(&digest);
            let Ok(listing) = fs::read_dir(&session) else {
                continue;
            };
            for call in listing.flatten() {
                let name = call.file_name();
                let staged = name
                    .to_str()
                    .and_then(|name| name.strip_prefix(STAGING_PREFIX))
                    .is_some_and(is_call_id);
                if staged && fs::remove_dir_all(call.path()).is_ok() {
                    removed += 1;
                }
            }
            let _ = fs::remove_dir(session);
        }
        Ok(removed)
    }

    pub(crate) fn sessions_dir(&self) -> &Path {
        &self.sessions
    }

    /// The directory name a session id maps to.
    pub fn session_digest(session_id: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"guard-undo-session\0");
        hasher.update(session_id.as_bytes());
        hex::encode(&hasher.finalize()[..16])
    }

    /// Starts a call record for a session and a writable root.
    pub fn begin(&self, session_id: &str, root: &Path, origin: Origin) -> Result<CallWriter> {
        self.begin_in(&Self::session_digest(session_id), root, origin)
    }

    /// The root is stored resolved, so a restore can reopen it one
    /// component at a time without following a link.
    pub(crate) fn begin_in(&self, digest: &str, root: &Path, origin: Origin) -> Result<CallWriter> {
        let root = fs::canonicalize(root).map_err(unavailable("cannot open a writable root"))?;
        let pin = self.pin()?;
        let session = self.sessions.join(digest);
        owner_only_dir(&session)?;
        let call = new_call_id()?;
        let staging = session.join(format!("{STAGING_PREFIX}{call}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&staging)
            .map_err(unavailable("cannot create a call record"))?;
        let writer = CallWriter {
            blobs: staging.join(BLOBS),
            done: session.join(&call),
            staging,
            root: root.clone(),
            record: CallRecord {
                schema: CALL_SCHEMA.to_owned(),
                call,
                root: encode(root.as_os_str().as_encoded_bytes()),
                created_at: now_secs(),
                origin,
                group: None,
                metadata: false,
                provisional: false,
                entries: Vec::new(),
            },
            next_blob: 0,
            committed: false,
            published: false,
            restore_lock: self.restore_lock.clone(),
            _pin: pin,
        };
        DirBuilder::new()
            .mode(0o700)
            .create(&writer.blobs)
            .map_err(unavailable("cannot create a call record"))?;
        Ok(writer)
    }

    /// Every session, each with its calls oldest first. A call whose record
    /// does not parse is skipped, never guessed at, and so is every member of
    /// a group expiry has begun to remove.
    pub fn sessions(&self) -> Result<Vec<Session>> {
        self.sessions_with(&self.expired_groups()?)
    }

    /// Every session, with the members of groups whose markers are in
    /// `hidden` left out.
    pub(crate) fn sessions_with(&self, hidden: &HashSet<String>) -> Result<Vec<Session>> {
        let mut sessions = Vec::new();
        for entry in fs::read_dir(&self.sessions).map_err(unavailable("cannot read the journal"))? {
            let entry = entry.map_err(unavailable("cannot read the journal"))?;
            let Some(digest) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !is_digest(&digest) {
                continue;
            }
            let calls = self.records_in(&digest, hidden)?;
            if !calls.is_empty() {
                sessions.push(Session { digest, calls });
            }
        }
        sessions.sort_by(|a, b| a.calls[0].call.cmp(&b.calls[0].call));
        Ok(sessions)
    }

    pub(crate) fn calls_in(&self, digest: &str) -> Result<Vec<CallRecord>> {
        self.records_in(digest, &self.expired_groups()?)
    }

    fn records_in(&self, digest: &str, hidden: &HashSet<String>) -> Result<Vec<CallRecord>> {
        let dir = self.sessions.join(digest);
        let mut calls = Vec::new();
        let listing = match fs::read_dir(&dir) {
            Ok(listing) => listing,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(calls),
            Err(_) => return Err(JournalError::Unavailable("cannot read the journal")),
        };
        for entry in listing {
            let entry = entry.map_err(unavailable("cannot read the journal"))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with('.') {
                continue;
            }
            if let Some(record) = read_record(&dir.join(name)) {
                let expiring = record
                    .group
                    .as_ref()
                    .is_some_and(|group| hidden.contains(&crate::expiring::marker(group)));
                if record.call == name && !expiring {
                    calls.push(record);
                }
            }
        }
        calls.sort_by(|a, b| a.call.cmp(&b.call));
        Ok(calls)
    }

    /// The session digest and record of one call.
    pub fn find_call(&self, call: &str) -> Result<Option<(String, CallRecord)>> {
        Ok(self.sessions()?.into_iter().find_map(|session| {
            let digest = session.digest;
            session
                .calls
                .into_iter()
                .find(|record| record.call == call)
                .map(|record| (digest, record))
        }))
    }

    /// The blob file of a kept regular file.
    pub(crate) fn blob(&self, digest: &str, call: &str, blob: &str) -> Option<PathBuf> {
        let plain = !blob.is_empty() && blob.bytes().all(|byte| byte.is_ascii_digit());
        (plain && is_digest(digest) && is_call_id(call))
            .then(|| self.sessions.join(digest).join(call).join(BLOBS).join(blob))
    }

    pub(crate) fn remove_call(&self, digest: &str, call: &str) -> Result<()> {
        if !is_digest(digest) || !is_call_id(call) {
            return Err(JournalError::Unavailable("cannot remove a call record"));
        }
        let session = self.sessions.join(digest);
        fs::remove_dir_all(session.join(call))
            .map_err(unavailable("cannot remove a call record"))?;
        let _ = fs::remove_dir(session);
        Ok(())
    }
}

/// A call record being written.
#[derive(Debug)]
pub struct CallWriter {
    staging: PathBuf,
    /// The writable root, resolved.
    root: PathBuf,
    blobs: PathBuf,
    done: PathBuf,
    record: CallRecord,
    next_blob: u64,
    committed: bool,
    /// Whether the record is already in place (see [`CallWriter::publish`]).
    published: bool,
    restore_lock: PathBuf,
    _pin: Pin,
}

impl CallWriter {
    pub fn call(&self) -> &str {
        &self.record.call
    }

    /// Waits out any restore in progress and holds the next one off, as
    /// [`Journal::restore_gate`] does. A restore plans from records it read
    /// under the gate, so copies its plan names stay in place while it holds it.
    pub(crate) fn restore_gate(&self) -> Result<RestoreGate> {
        RestoreGate::take(&self.restore_lock)
    }

    /// The writable root this record is for, with every link resolved.
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn entries(&self) -> &[Kept] {
        &self.record.entries
    }

    pub(crate) fn keep(&mut self, path: &[u8], prior: Prior) {
        self.record.entries.push(Kept {
            path: encode(path),
            prior,
        });
    }

    /// A fresh blob name and the path to write it at.
    pub(crate) fn new_blob(&mut self) -> (String, PathBuf) {
        let name = self.next_blob.to_string();
        self.next_blob += 1;
        let path = self.blobs.join(&name);
        (name, path)
    }

    pub(crate) fn blobs_dir(&self) -> &Path {
        &self.blobs
    }

    pub(crate) fn blob_path(&self, name: &str) -> PathBuf {
        self.blobs.join(name)
    }

    pub fn retain(&mut self, keep: impl FnMut(&Kept) -> bool) {
        self.record.entries.retain(keep);
    }

    /// Moves the record's time back, for expiry tests.
    #[cfg(test)]
    pub(crate) fn backdate(&mut self, secs: u64) {
        self.record.created_at = self.record.created_at.saturating_sub(secs);
    }

    /// Ties this record to the others one restore, or one contained
    /// command, writes, so restoring any of them restores all.
    pub fn set_group(&mut self, group: &str) {
        self.record.group = Some(group.to_owned());
    }

    /// Names `root` as where a restore writes back. The copies are still read
    /// from [`Self::root`], another path of the same tree, such as a mount
    /// that ends with the session.
    pub fn restore_to(&mut self, root: &Path) -> Result<()> {
        let root = fs::canonicalize(root).map_err(unavailable("cannot open a writable root"))?;
        self.record.root = encode(root.as_os_str().as_encoded_bytes());
        Ok(())
    }

    /// Marks the root as Git metadata (see [`CallRecord::metadata`]).
    pub(crate) fn mark_metadata(&mut self) {
        self.record.metadata = true;
    }

    /// Publishes the record as it stands, before the run it guards, so what
    /// it kept stays restorable even when the run's process dies. The writer
    /// stays open: [`CallWriter::commit`] then replaces the record.
    pub fn publish(&mut self) -> Result<()> {
        let settled = !self.record.provisional;
        self.record.provisional = true;
        let written = self.write_record(&self.staging.join(RECORD));
        self.record.provisional = !settled;
        written?;
        fs::rename(&self.staging, &self.done).map_err(unavailable("cannot write a call record"))?;
        self.published = true;
        self.blobs = self.done.join(BLOBS);
        Ok(())
    }

    /// Writes the record and publishes the call. A call that kept nothing
    /// leaves nothing behind and returns `None`. A published call that fails
    /// here keeps the record [`CallWriter::publish`] wrote.
    pub fn commit(mut self) -> Result<Option<String>> {
        if self.record.entries.is_empty() {
            if self.published {
                self.committed = true;
                fs::remove_dir_all(&self.done)
                    .map_err(unavailable("cannot remove a call record"))?;
                if let Some(session) = self.done.parent() {
                    let _ = fs::remove_dir(session);
                }
            }
            return Ok(None);
        }
        if self.published {
            let scratch = self.done.join(RECORD_SCRATCH);
            let _ = fs::remove_file(&scratch);
            self.write_record(&scratch)?;
            fs::rename(&scratch, self.done.join(RECORD))
                .map_err(unavailable("cannot write a call record"))?;
        } else {
            self.write_record(&self.staging.join(RECORD))?;
            fs::rename(&self.staging, &self.done)
                .map_err(unavailable("cannot write a call record"))?;
        }
        self.committed = true;
        Ok(Some(self.record.call.clone()))
    }

    /// Removes the call, published or not: the run it guarded never
    /// started, so its record would only restore over later edits.
    pub(crate) fn discard(mut self) -> Result<()> {
        self.committed = true;
        let dir = if self.published {
            &self.done
        } else {
            &self.staging
        };
        fs::remove_dir_all(dir).map_err(unavailable("cannot remove a call record"))?;
        if let Some(session) = self.done.parent() {
            let _ = fs::remove_dir(session);
        }
        Ok(())
    }

    fn write_record(&self, path: &Path) -> Result<()> {
        let text =
            serde_json::to_vec(&self.record).map_err(unavailable("cannot write a call record"))?;
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(path)
            .map_err(unavailable("cannot write a call record"))?;
        file.write_all(&text)
            .and_then(|()| file.sync_all())
            .map_err(unavailable("cannot write a call record"))
    }
}

impl Drop for CallWriter {
    fn drop(&mut self) {
        if !self.committed && !self.published {
            let _ = fs::remove_dir_all(&self.staging);
        }
    }
}

fn read_record(dir: &Path) -> Option<CallRecord> {
    let text = fs::read(dir.join(RECORD)).ok()?;
    let record: CallRecord = serde_json::from_slice(&text).ok()?;
    (record.schema == CALL_SCHEMA).then_some(record)
}

/// Creates `path` owner-only, or checks an existing one is a directory this
/// user owns, and narrows it to owner-only.
pub(crate) fn owner_only_dir(path: &Path) -> Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(JournalError::Unavailable("cannot create the journal")),
    }
    let meta = fs::symlink_metadata(path).map_err(unavailable("cannot open the journal"))?;
    if !meta.is_dir() || meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(JournalError::Unavailable(
            "the journal is not a directory this user owns",
        ));
    }
    if meta.mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(unavailable("cannot narrow the journal's permissions"))?;
    }
    Ok(())
}

/// A fresh call id. Also names the group of records one command or one
/// restore writes.
pub fn new_call_id() -> Result<String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(unavailable("the clock is before the epoch"))?
        .as_nanos();
    let mut suffix = [0u8; 4];
    getrandom::fill(&mut suffix).map_err(unavailable("no randomness for a call id"))?;
    Ok(format!("{nanos:020}-{}", hex::encode(suffix)))
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[path = "store_view.rs"]
mod view;

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
