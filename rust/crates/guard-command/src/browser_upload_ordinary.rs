//! Whether an upload sends only ordinary workspace files (SBP-T055).
//!
//! A saved "Always allow uploads to this site" covers a call only when Guard read every file it
//! names: a regular file in the workspace, no secret-shaped name, a size Guard can read whole and
//! no secret in its text. The content is on a short list: plain UTF-8 text, or a whole picture.
//! Anything else could hold text Guard cannot see. One missing fact, and the upload asks.
//!
//! Guard reads the files when the call is decided. A program that swaps a file between that
//! moment and the browser's own read is outside what this check sees.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde_json::{Map, Value};

use crate::browser_upload_files::{names_are_exact, upload_files, upload_paths};

/// The largest file Guard reads for this.
const MAX_BYTES: u64 = 5 * 1024 * 1024;

/// Whether every file this upload call names is an ordinary file of `workspace`. `is_picture` says
/// whether content is a whole picture of the kind the extension names.
#[must_use]
pub fn uploads_ordinary_files(
    arguments: &Map<String, Value>,
    workspace: Option<&Path>,
    home: Option<&Path>,
    is_picture: fn(&str, &[u8]) -> bool,
) -> bool {
    if workspace.is_none() || !names_are_exact(arguments) {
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
    paths.len() == listed.files.len() && paths.iter().all(|path| holds_no_secret(path, is_picture))
}

fn holds_no_secret(path: &Path, is_picture: fn(&str, &[u8]) -> bool) -> bool {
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
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !plain_text(&bytes) && !is_picture(&extension, &bytes) {
        return false;
    }
    !crate::pretool::document_holds_literal_secret(&String::from_utf8_lossy(&bytes))
}

/// UTF-8 text without control characters, which the secret check reads whole. Another encoding
/// would hide a secret from it.
fn plain_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        !text
            .chars()
            .any(|letter| letter.is_control() && !matches!(letter, '\t' | '\n' | '\r' | '\u{c}'))
    })
}

#[cfg(test)]
#[path = "browser_upload_ordinary_tests.rs"]
mod tests;
