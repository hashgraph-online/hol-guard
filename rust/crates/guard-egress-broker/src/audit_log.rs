//! The broker's audit log: one JSON line per connection, in the custody
//! directory (GSB-T070, T076).
//!
//! The log holds only what an [`Event`] holds: no path, query, header or
//! body, and an unknown host only as a digest. It is bounded. Each resident
//! start, and each time the log reaches its cap, moves the current file to
//! `audit.1.jsonl`, replacing the one before, so at most two logs exist.
//! A write that fails is dropped: the audit never blocks a connection.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::audit::{Audit, Event};
use crate::custody::{create_private, custody_directory, private_directory};

pub const AUDIT_FILE: &str = "audit.jsonl";
const PREVIOUS_FILE: &str = "audit.1.jsonl";
pub const MAX_AUDIT_BYTES: u64 = 4 * 1024 * 1024;

pub struct FileAudit {
    path: PathBuf,
    cap: u64,
    state: Mutex<Option<(File, u64)>>,
}

impl FileAudit {
    /// The log under `guard_home`, started fresh.
    pub fn open(guard_home: &Path) -> std::io::Result<Self> {
        Self::with_cap(guard_home, MAX_AUDIT_BYTES)
    }

    pub fn with_cap(guard_home: &Path, cap: u64) -> std::io::Result<Self> {
        let directory = custody_directory(guard_home);
        private_directory(&directory)?;
        let audit = Self {
            path: directory.join(AUDIT_FILE),
            cap,
            state: Mutex::new(None),
        };
        let file = audit.rotate()?;
        *audit.state.lock().map_err(|_| std::io::ErrorKind::Other)? = Some((file, 0));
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
}

impl Audit for FileAudit {
    fn record(&self, event: &Event) {
        let Ok(serde_json::Value::Object(mut line)) = serde_json::to_value(event) else {
            return;
        };
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        line.insert("at_ms".to_owned(), at.into());
        let Ok(mut bytes) = serde_json::to_vec(&line) else {
            return;
        };
        bytes.push(b'\n');
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if state
            .as_ref()
            .is_some_and(|(_, written)| written + bytes.len() as u64 > self.cap)
        {
            *state = self.rotate().ok().map(|file| (file, 0));
        }
        if let Some((file, written)) = state.as_mut() {
            if file.write_all(&bytes).is_ok() {
                *written += bytes.len() as u64;
            }
        }
    }
}

#[cfg(test)]
#[path = "audit_log_tests.rs"]
mod tests;
