//! Whether an upload sends only ordinary workspace files (SBP-T055).
//!
//! A saved "Always allow uploads to this site" covers a call only when Guard read every file it
//! names: a regular file in the workspace, no secret-shaped name, a size Guard can read whole and
//! no secret in its text. One missing fact, and the upload asks.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde_json::{Map, Value};

use crate::browser_upload_files::{upload_files, upload_paths};

/// The largest file Guard reads for this.
const MAX_BYTES: u64 = 5 * 1024 * 1024;

/// Whether every file this upload call names is an ordinary file of `workspace`.
#[must_use]
pub fn uploads_ordinary_files(
    arguments: &Map<String, Value>,
    workspace: Option<&Path>,
    home: Option<&Path>,
) -> bool {
    if workspace.is_none() {
        return false;
    }
    let listed = upload_files(arguments, workspace, home);
    if listed.files.is_empty()
        || listed.more != 0
        || listed.files.iter().any(|file| file.strict.is_some())
    {
        return false;
    }
    let paths = upload_paths(arguments, workspace, home);
    paths.len() == listed.files.len() && paths.iter().all(|path| holds_no_secret(path))
}

fn holds_no_secret(path: &Path) -> bool {
    // Asked before opening, so a named pipe is never waited on.
    if !std::fs::metadata(path).is_ok_and(|found| found.is_file() && found.len() <= MAX_BYTES) {
        return false;
    }
    let Ok(file) = File::open(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    if file.take(MAX_BYTES + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > MAX_BYTES {
        return false;
    }
    // An archive or office file packs its text, so Guard cannot see what it holds.
    if packed(&bytes) {
        return false;
    }
    !crate::pretool::document_holds_literal_secret(&String::from_utf8_lossy(&bytes))
}

/// Whether the content is a known packed format.
fn packed(bytes: &[u8]) -> bool {
    const STARTS: [&[u8]; 7] = [
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"\x1f\x8b",
        b"BZh",
        b"\xfd7zXZ",
        b"7z\xbc\xaf\x27\x1c",
        b"\x28\xb5\x2f\xfd",
    ];
    STARTS.iter().any(|start| bytes.starts_with(start))
        || bytes.starts_with(b"Rar!")
        || bytes.get(257..262) == Some(b"ustar".as_slice())
}

#[cfg(test)]
#[path = "browser_upload_ordinary_tests.rs"]
mod tests;
