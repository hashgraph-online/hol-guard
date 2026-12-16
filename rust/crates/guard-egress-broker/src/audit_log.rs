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

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::audit::{Audit, Event};
use crate::audit_chain;
use crate::custody::{create_private, custody_directory, private_directory};

pub const AUDIT_FILE: &str = "audit.jsonl";
pub(crate) const PREVIOUS_FILE: &str = "audit.1.jsonl";
pub const MAX_AUDIT_BYTES: u64 = 4 * 1024 * 1024;

pub struct FileAudit {
    path: PathBuf,
    cap: u64,
    key: Zeroizing<Vec<u8>>,
    state: Mutex<Chain>,
}

struct Chain {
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
        let (seq, prev) = audit_chain::tail(&directory, cap.saturating_mul(2))
            .unwrap_or_else(|| (0, audit_chain::GENESIS.to_owned()));
        let audit = Self {
            path: directory.join(AUDIT_FILE),
            cap,
            key,
            state: Mutex::new(Chain {
                file: None,
                seq,
                prev,
            }),
        };
        let file = audit.rotate()?;
        audit
            .state
            .lock()
            .map_err(|_| std::io::Error::other("audit state"))?
            .file = Some((file, 0));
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

    /// Write one record; whether all of it was kept.
    fn write(&self, event: &Event) -> bool {
        let Ok(serde_json::Value::Object(mut line)) = serde_json::to_value(event) else {
            return false;
        };
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        line.insert("at_ms".to_owned(), at.into());
        let Ok(mut chain) = self.state.lock() else {
            return false;
        };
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
