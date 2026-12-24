//! A record written before a copy-back's first step.
//!
//! A copy-back that replaces files one at a time can be cut off between two
//! of them. So the prior state of every path is kept first, with every path
//! pending, and an applied mark is appended and synced after each path lands.
//! A path still pending after a crash may or may not have been written; the
//! record says what it held before and what it would hold after, and the
//! reader compares the live path with both.
//!
//! One call is a directory: `record.json`, `applied`, and `blobs/` holding
//! prior contents under their digests. It is staged beside its final name and
//! renamed into place, so a reader never sees half a record. The caller
//! provides the directory calls live in and keeps it private to the user.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::record::{components, decode, is_call_id, Origin};
use crate::{unavailable, Budget, JournalError, Limit, Result};

pub const BOX_SCHEMA: &str = "guard-undo-box.v1";
/// Keeping prior contents must leave the volume at least this much room.
pub const FREE_RESERVE: u64 = 2 << 30;

const RECORD: &str = "record.json";
const APPLIED: &str = "applied";
const BLOBS: &str = "blobs";
const STAGING_PREFIX: &str = ".staging-";
const RECORD_LIMIT: u64 = 256 << 20;
/// A mark is a step's index in ten digits and a newline.
const MARK: usize = 11;
const END: &[u8; MARK] = b"copied-out\n";

/// What a path holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum State {
    Absent,
    Directory,
    File {
        /// Lowercase hex SHA-256 of the content.
        digest: String,
        len: u64,
    },
}

/// One change to one path. A path that changes from a file to a directory is
/// two steps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Index into the record's roots.
    pub root: usize,
    /// Hex of the relative path's UTF-8 bytes, components joined by `/`.
    pub path: String,
    pub before: State,
    pub after: State,
    /// Inside a directory a build or a package manager recreates: the prior
    /// content is not kept and a restore leaves the path alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rebuildable: bool,
}

impl Step {
    /// The length of the prior content this step keeps.
    fn kept(&self) -> Option<(&str, u64)> {
        match &self.before {
            State::File { digest, len } if !self.rebuildable => Some((digest, *len)),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxRecord {
    pub schema: String,
    /// Sortable: creation time in nanoseconds, then a random suffix.
    pub call: String,
    /// Seconds since the epoch.
    pub created_at: u64,
    pub origin: Origin,
    /// Hex of each live root's UTF-8 bytes.
    pub roots: Vec<String>,
    /// Which folder each root was, so that another one put at its path later
    /// is not mistaken for it.
    #[serde(default)]
    pub identities: Vec<String>,
    /// In the order they are applied.
    pub steps: Vec<Step>,
}

/// The live roots of a record, as [`BoxRecord`] writes them.
#[derive(Clone, Debug, Default)]
pub struct Roots {
    pub paths: Vec<String>,
    pub identities: Vec<String>,
}

impl From<Vec<String>> for Roots {
    fn from(paths: Vec<String>) -> Self {
        Self {
            paths,
            identities: Vec::new(),
        }
    }
}

/// A published record whose steps are being applied.
#[derive(Debug)]
pub struct WriteAhead {
    call: String,
    steps: usize,
    log: File,
}

impl WriteAhead {
    /// Publishes a record with every step pending. `prior` returns the live
    /// content of a step's path; it must still be what the step says. `free`
    /// is the free space on the journal's volume. On an error nothing is
    /// published and no step may be applied.
    pub fn begin(
        calls: &Path,
        origin: Origin,
        roots: impl Into<Roots>,
        steps: Vec<Step>,
        budget: &Budget,
        free: u64,
        prior: &mut dyn FnMut(usize, &Step) -> Result<Vec<u8>>,
    ) -> Result<WriteAhead> {
        let until = Instant::now() + budget.time;
        if steps.len() > budget.entries {
            return Err(JournalError::OverBudget(Limit::Entries));
        }
        let bytes = steps
            .iter()
            .filter_map(Step::kept)
            .try_fold(0u64, |sum, (_, len)| sum.checked_add(len))
            .ok_or(JournalError::OverBudget(Limit::Bytes))?;
        if bytes > budget.bytes {
            return Err(JournalError::OverBudget(Limit::Bytes));
        }
        if free < bytes.saturating_add(FREE_RESERVE) {
            return Err(JournalError::OverBudget(Limit::DiskPressure));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(unavailable("the clock is before the epoch"))?;
        let mut entropy = [0u8; 4];
        getrandom::fill(&mut entropy).map_err(unavailable("no randomness"))?;
        let call = format!("{:020}-{}", now.as_nanos(), hex::encode(entropy));
        let roots = roots.into();
        let record = BoxRecord {
            schema: BOX_SCHEMA.to_owned(),
            call: call.clone(),
            created_at: now.as_secs(),
            origin,
            roots: roots.paths,
            identities: roots.identities,
            steps,
        };
        validate(&record, &call)?;
        let staging = calls.join(format!("{STAGING_PREFIX}{call}"));
        fs::create_dir(&staging).map_err(unavailable("a record cannot be created"))?;
        let published = stage(&staging, &record, until, prior).and_then(|()| {
            fs::rename(&staging, calls.join(&call))
                .map_err(unavailable("a record cannot be published"))
        });
        if let Err(error) = published {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
        sync_directory(calls)?;
        let log = OpenOptions::new()
            .append(true)
            .open(calls.join(&call).join(APPLIED))
            .map_err(unavailable("the applied log cannot be opened"))?;
        Ok(WriteAhead {
            call,
            steps: record.steps.len(),
            log,
        })
    }

    pub fn call(&self) -> &str {
        &self.call
    }

    /// Marks a step that has landed. Call it before the next step.
    pub fn applied(&mut self, step: usize) -> Result<()> {
        if step >= self.steps {
            return Err(JournalError::Unavailable("no such step"));
        }
        self.append(format!("{step:010}\n").as_bytes())
    }

    /// Says that the copy-back stopped on its own, whether or not it applied
    /// every step. A step still pending was then never applied. Leave it out
    /// when a step failed and may have changed its path.
    pub fn end(mut self) -> Result<()> {
        self.append(END)
    }

    fn append(&mut self, mark: &[u8]) -> Result<()> {
        self.log
            .write_all(mark)
            .and_then(|()| self.log.sync_all())
            .map_err(unavailable("the applied log cannot be written"))
    }
}

fn stage(
    staging: &Path,
    record: &BoxRecord,
    until: Instant,
    prior: &mut dyn FnMut(usize, &Step) -> Result<Vec<u8>>,
) -> Result<()> {
    let blobs = staging.join(BLOBS);
    fs::create_dir(&blobs).map_err(unavailable("a record cannot be created"))?;
    let mut stored = BTreeSet::new();
    for (index, step) in record.steps.iter().enumerate() {
        let Some((digest, len)) = step.kept() else {
            continue;
        };
        if Instant::now() >= until {
            return Err(JournalError::OverBudget(Limit::Time));
        }
        if !stored.insert(digest) {
            continue;
        }
        let bytes = prior(index, step)?;
        if !holds(&bytes, digest, len) {
            return Err(JournalError::Unavailable("a live file changed"));
        }
        write_new(&blobs.join(digest), &bytes)?;
    }
    let text = serde_json::to_vec(record).map_err(unavailable("a record cannot be encoded"))?;
    if text.len() as u64 > RECORD_LIMIT {
        return Err(JournalError::OverBudget(Limit::Entries));
    }
    write_new(&staging.join(RECORD), &text)?;
    write_new(&staging.join(APPLIED), b"")?;
    sync_directory(&blobs)?;
    sync_directory(staging)
}

fn holds(bytes: &[u8], digest: &str, len: u64) -> bool {
    bytes.len() as u64 == len && hex::encode(Sha256::digest(bytes)) == digest
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .map_err(unavailable("a record cannot be written"))
}

/// A new name is durable on Unix only once its directory is synced. Windows
/// offers no such call; NTFS logs the names in order, ahead of the marks.
fn sync_directory(path: &Path) -> Result<()> {
    if cfg!(unix) {
        File::open(path)
            .and_then(|directory| directory.sync_all())
            .map_err(unavailable("a record cannot be synced"))?;
    }
    Ok(())
}

/// A record as it was left.
#[derive(Debug)]
pub struct Kept {
    pub record: BoxRecord,
    /// One per step: whether it was marked as landed.
    pub applied: Vec<bool>,
    /// Whether the copy-back stopped on its own. When false it was cut off,
    /// and one pending step may have landed without its mark.
    pub ended: bool,
    blobs: PathBuf,
}

impl Kept {
    pub fn load(calls: &Path, call: &str) -> Result<Kept> {
        if !is_call_id(call) {
            return Err(JournalError::Unavailable("no such record"));
        }
        let directory = calls.join(call);
        let text = read(&directory.join(RECORD), RECORD_LIMIT)?;
        let record: BoxRecord =
            serde_json::from_slice(&text).map_err(unavailable("a record cannot be decoded"))?;
        validate(&record, call)?;
        let limit = (record.steps.len() as u64 + 2) * MARK as u64;
        let log = read(&directory.join(APPLIED), limit)?;
        let (applied, ended) = marks(&log, record.steps.len())?;
        Ok(Kept {
            record,
            applied,
            ended,
            blobs: directory.join(BLOBS),
        })
    }

    /// One per step: whether it landed or may have. Each mark is synced before
    /// the next step starts, so of the steps without one only the first can
    /// have been reached, and only when the copy-back was cut off.
    pub fn landed(&self) -> Vec<bool> {
        let mut landed = self.applied.clone();
        let next = landed.iter_mut().find(|applied| !**applied);
        if let Some(next) = next.filter(|_| !self.ended) {
            *next = true;
        }
        landed
    }

    /// The content a step's path held before, checked against the record.
    pub fn prior(&self, step: usize) -> Result<Vec<u8>> {
        let (digest, len) = self
            .record
            .steps
            .get(step)
            .and_then(Step::kept)
            .ok_or(JournalError::Unavailable("no content was kept"))?;
        let bytes = read(&self.blobs.join(digest), len)?;
        if !holds(&bytes, digest, len) {
            return Err(JournalError::Unavailable("kept content was changed"));
        }
        Ok(bytes)
    }
}

/// The published calls, oldest first.
pub fn calls(directory: &Path) -> Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).map_err(unavailable("the journal cannot be listed"))? {
        let entry = entry.map_err(unavailable("the journal cannot be listed"))?;
        if let Some(name) = entry.file_name().to_str().filter(|name| is_call_id(name)) {
            found.push(name.to_owned());
        }
    }
    found.sort();
    Ok(found)
}

fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let what = "a record cannot be read";
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(unavailable(what))?;
    if bytes.len() as u64 > limit {
        return Err(JournalError::Unavailable(what));
    }
    Ok(bytes)
}

/// Reads the applied log. Only its last mark can be torn, because each is
/// synced before the next; a torn one leaves its step pending. Anything else
/// that is not a mark means the log is not ours to read.
fn marks(log: &[u8], steps: usize) -> Result<(Vec<bool>, bool)> {
    let mut applied = vec![false; steps];
    let mut ended = false;
    let mut chunks = log.chunks(MARK).peekable();
    while let Some(chunk) = chunks.next() {
        let step = chunk
            .strip_suffix(b"\n")
            .filter(|digits| digits.len() == MARK - 1 && digits.iter().all(u8::is_ascii_digit))
            .and_then(|digits| std::str::from_utf8(digits).ok()?.parse::<usize>().ok())
            .filter(|step| *step < steps);
        match step {
            Some(step) if !ended => applied[step] = true,
            _ if chunk == END && !ended => ended = true,
            _ if !ended && chunks.peek().is_none() => {}
            _ => return Err(JournalError::Unavailable("the applied log is damaged")),
        }
    }
    Ok((applied, ended))
}

/// Whether Windows reads `name` as one entry of the directory it is in. A
/// separator, a drive or stream colon, a trailing dot or space, and a device
/// name each lead somewhere else, so a damaged record holding one could write
/// outside its root. The record describes Windows trees whichever platform
/// reads it, and ordinary Windows programs avoid all of these names, so they
/// are refused everywhere: a copy-back that needs one does not start.
fn plain_name(name: &str) -> bool {
    let reserved = |character: char| {
        character < ' ' || matches!(character, '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
    };
    !name.contains(reserved) && !name.ends_with(['.', ' ']) && !names_a_device(name)
}

/// A device name keeps its meaning with any extension after it.
fn names_a_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    let port = |rest: &str| {
        let mut digits = rest.chars();
        matches!(
            digits.next(),
            Some('1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}')
        ) && digits.next().is_none()
    };
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || stem.strip_prefix("COM").is_some_and(port)
        || stem.strip_prefix("LPT").is_some_and(port)
}

fn validate(record: &BoxRecord, call: &str) -> Result<()> {
    let state = |state: &State| match state {
        State::File { digest, .. } => {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }
        _ => true,
    };
    let text = |field: &str| decode(field).and_then(|bytes| String::from_utf8(bytes).ok());
    let valid = record.schema == BOX_SCHEMA
        && record.call == call
        && is_call_id(call)
        && record
            .roots
            .iter()
            .all(|root| text(root).is_some_and(|root| !root.is_empty() && !root.contains('\0')))
        && record.steps.iter().all(|step| {
            step.root < record.roots.len()
                && text(&step.path).is_some_and(|path| {
                    components(path.as_bytes()).is_some() && path.split('/').all(plain_name)
                })
                && state(&step.before)
                && state(&step.after)
                && step.before != step.after
        });
    valid
        .then_some(())
        .ok_or(JournalError::Unavailable("a record is not valid"))
}

#[cfg(test)]
#[path = "write_ahead_tests.rs"]
mod tests;
