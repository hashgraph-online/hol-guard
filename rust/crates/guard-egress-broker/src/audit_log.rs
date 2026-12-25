//! The broker's audit log: one JSON record per connection, in the custody
//! directory (GSB-T070, T076, T150 to T155).
//!
//! The log holds only what an [`Event`] holds: no path, query, header or
//! body, and an unknown host only as a digest. Each record is chained to the
//! one before it under the resident's key (`audit_chain`).
//!
//! The log is bounded from the first version (GSB-T155): each resident start,
//! and each time the log reaches its cap, moves the current file to
//! `audit.1.jsonl`, replacing the one before, so at most two logs of
//! [`MAX_AUDIT_BYTES`] each exist and the oldest records age out first. The
//! chain carries across both moves.
//!
//! A connection's opening record must be kept before the broker reaches
//! anything (S6): [`Audit::admit`] reports a failed write, and the broker
//! refuses the connection. Other records are evidence only, and a failed
//! write of one is dropped. A write that fails part way is cut back, so the
//! next record starts on a line of its own.
//!
//! Before each record the file at the log's name is compared with the one
//! the broker holds open, by identity and length. A log that was removed,
//! replaced or cut is not written to again: a new one starts, its first
//! record says which of the three happened, and a file found at the name is
//! kept beside it, up to [`MAX_ASIDE`] of them. When no new log can be made,
//! the connection is refused. A log another broker of this Guard home moved
//! to the previous name is not lost: readers still see it, so this broker
//! goes on writing to it. At start, a log whose last record this home's key
//! did not seal is a replacement too.
//! The comparison and the write are two steps, so a log removed between them
//! can still take that one record with it; the next record names the loss.
//! Bytes changed without changing the length show only when the chain is
//! verified.

use std::fs::{File, Metadata};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::audit::{Audit, Event};
use crate::audit_chain;
use crate::custody::{create_private, custody_directory, private_directory};

pub const AUDIT_FILE: &str = "audit.jsonl";
pub const PREVIOUS_FILE: &str = "audit.1.jsonl";
pub const MAX_AUDIT_BYTES: u64 = 4 * 1024 * 1024;

/// The phase of the first record of a log that takes over from a lost one:
/// the old log's name was gone, held another file, or held the same file with
/// a length the broker did not leave.
pub const LOG_MISSING: &str = "log-missing";
pub const LOG_REPLACED: &str = "log-replaced";
pub const LOG_CHANGED: &str = "log-changed";
/// Before the random part of the name a file found in the log's place gets.
const ASIDE_PREFIX: &str = "audit.aside-";
/// The files kept aside. None is ever deleted, so one more replacement makes
/// the broker refuse until someone has looked at them.
const MAX_ASIDE: usize = 4;

pub struct FileAudit {
    path: PathBuf,
    cap: u64,
    key: Zeroizing<Vec<u8>>,
    state: Mutex<Chain>,
}

struct Chain {
    /// Why the last log was lost, until a new log holds a record saying so.
    lost: Option<&'static str>,
    /// The open log and the bytes written to it; `None` after a rotation
    /// that could not create the next file, until one can.
    file: Option<(File, u64)>,
    seq: u64,
    prev: String,
}

impl FileAudit {
    /// The log under `guard_home`, started in a fresh file.
    pub fn open(guard_home: &Path) -> std::io::Result<Self> {
        Self::with_cap(guard_home, MAX_AUDIT_BYTES)
    }

    pub fn with_cap(guard_home: &Path, cap: u64) -> std::io::Result<Self> {
        let directory = custody_directory(guard_home);
        private_directory(&directory)?;
        let key = audit_chain::load_or_create_key(&directory)?;
        let path = directory.join(AUDIT_FILE);
        let span = cap.saturating_mul(2);
        let replaced = std::fs::symlink_metadata(&path).is_ok()
            && !audit_chain::ends_with_own_record(&key, &path, span);
        // A log that is not this home's says nothing about where the chain is.
        let logs = &audit_chain::AUDIT_FILES[..if replaced { 1 } else { 2 }];
        let (seq, prev) = audit_chain::tail(&directory, logs, span)
            .unwrap_or_else(|| (0, audit_chain::GENESIS.to_owned()));
        let audit = Self {
            path,
            cap,
            key,
            state: Mutex::new(Chain {
                // It does not take the previous log's place: the first record
                // moves it aside and names the loss.
                lost: replaced.then_some(LOG_REPLACED),
                file: None,
                seq,
                prev,
            }),
        };
        if !replaced {
            let file = audit.rotate()?;
            audit
                .state
                .lock()
                .map_err(|_| std::io::Error::other("audit state"))?
                .file = Some((file, 0));
        }
        Ok(audit)
    }

    /// Move the current log aside and create a new one.
    fn rotate(&self) -> std::io::Result<File> {
        if std::fs::symlink_metadata(&self.path).is_ok() {
            std::fs::rename(&self.path, self.path.with_file_name(PREVIOUS_FILE))?;
        }
        create_private(&self.path)
    }

    /// The current log's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append `event`, or say that it was not kept.
    ///
    /// The broker keeps the log open, so a log removed or replaced under it
    /// would take records no reader can see. The file now at the log's name
    /// is compared with the open one first; when it is not the log as last
    /// written, a new log starts, whose first record names the gap.
    fn write(&self, event: &Event) -> bool {
        let Ok(Value::Object(line)) = serde_json::to_value(event) else {
            return false;
        };
        let Ok(mut chain) = self.state.lock() else {
            return false;
        };
        if let Some((file, written)) = chain.file.as_ref() {
            match self.loss(file, *written) {
                Ok(None) => {}
                Ok(Some(loss)) => {
                    chain.lost = Some(loss);
                    chain.file = None;
                }
                Err(_) => return false,
            }
        }
        if let Some(loss) = chain.lost {
            let mut marker = Map::new();
            marker.insert("phase".to_owned(), loss.into());
            chain.file = self.restart().ok().map(|file| (file, 0));
            if chain.file.is_none() || !self.append(&mut chain, marker) {
                // The unusable file is removed, so tries do not pile up, but
                // only while the name is still its own.
                if let Some((file, _)) = chain.file.take() {
                    if holds(&self.path, &file).is_ok_and(|named| named.is_some()) {
                        let _ = std::fs::remove_file(&self.path);
                    }
                }
                return false;
            }
            chain.lost = None;
        }
        self.append(&mut chain, line)
    }

    /// What became of the log since it was last written, if it is no longer
    /// the open file with `written` bytes. A link is never followed: one at
    /// the log's name is a replacement. An error is a name that cannot be
    /// looked at, so nothing more is admitted.
    fn loss(&self, open: &File, written: u64) -> std::io::Result<Option<&'static str>> {
        if let Some(length) = holds(&self.path, open)? {
            return Ok((length != written).then_some(LOG_CHANGED));
        }
        // Another broker of this Guard home started, or reached its cap, and
        // moved this log to the previous name. Its own log is left alone.
        if holds(&self.path.with_file_name(PREVIOUS_FILE), open)? == Some(written) {
            return Ok(None);
        }
        Ok(Some(match std::fs::symlink_metadata(&self.path) {
            Err(_) => LOG_MISSING,
            Ok(_) => LOG_REPLACED,
        }))
    }

    /// A new log after a loss. Whatever holds the log's name is moved to a
    /// name of its own, never over the previous log, which may be the only
    /// earlier records left.
    fn restart(&self) -> std::io::Result<File> {
        if std::fs::symlink_metadata(&self.path).is_ok() {
            let directory = self.path.parent().unwrap_or(Path::new("."));
            let mut aside = 0;
            for entry in std::fs::read_dir(directory)? {
                let name = entry?.file_name();
                aside += usize::from(name.to_string_lossy().starts_with(ASIDE_PREFIX));
            }
            if aside >= MAX_ASIDE {
                return Err(std::io::Error::other("too many logs set aside"));
            }
            let mut nonce = [0u8; 8];
            getrandom::fill(&mut nonce).map_err(|_| std::io::Error::other("no randomness"))?;
            let aside = format!("{ASIDE_PREFIX}{}.jsonl", hex::encode(nonce));
            std::fs::rename(&self.path, self.path.with_file_name(aside))?;
        }
        create_private(&self.path)
    }

    /// Chain `line` to the last record and append it to the open log.
    fn append(&self, chain: &mut Chain, mut line: Map<String, Value>) -> bool {
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        line.insert("at_ms".to_owned(), at.into());
        let seq = chain.seq + 1;
        let Some(mac) = audit_chain::seal(&self.key, &mut line, seq, &chain.prev) else {
            return false;
        };
        let Ok(mut bytes) = serde_json::to_vec(&line) else {
            return false;
        };
        bytes.push(b'\n');
        let full = chain
            .file
            .as_ref()
            .is_none_or(|(_, written)| written + bytes.len() as u64 > self.cap);
        if full {
            chain.file = self.rotate().ok().map(|file| (file, 0));
        }
        let Some((file, written)) = chain.file.as_mut() else {
            return false;
        };
        if file.write_all(&bytes).is_err() {
            let _ = file.set_len(*written);
            let _ = file.seek(SeekFrom::Start(*written));
            return false;
        }
        *written += bytes.len() as u64;
        chain.seq = seq;
        chain.prev = mac;
        true
    }
}

/// The length of the file at `path` when it is the `open` one; `None` when
/// the name is free or holds something else, a link included.
fn holds(path: &Path, open: &File) -> std::io::Result<Option<u64>> {
    let named = match std::fs::symlink_metadata(path) {
        Ok(named) => named,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let same = named.is_file() && same_file(path, &named, open)?;
    Ok(same.then_some(named.len()))
}

/// Whether the file named `path`, read as `named`, is the `open` one.
#[cfg(unix)]
fn same_file(_path: &Path, named: &Metadata, open: &File) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let open = open.metadata()?;
    Ok(named.dev() == open.dev() && named.ino() == open.ino())
}

/// Windows hands a file made under a name just freed the creation time of the
/// one before it, so only the volume and file ID tell the two apart.
#[cfg(windows)]
fn same_file(path: &Path, _named: &Metadata, open: &File) -> std::io::Result<bool> {
    use guard_runtime_windows_process::{handle_file_id, regular_file_id};
    match regular_file_id(path, false) {
        Ok((named, _)) => Ok(named == handle_file_id(open)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

impl Audit for FileAudit {
    fn record(&self, event: &Event) {
        let _ = self.write(event);
    }

    fn admit(&self, event: &Event) -> bool {
        self.write(event)
    }
}

#[cfg(test)]
#[path = "audit_log_tests.rs"]
mod tests;
