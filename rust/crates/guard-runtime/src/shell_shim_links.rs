//! The shell shim's links in Guard's home (ADR 0027, GSB-T047).
//!
//! The shim is this runtime, linked at `<guard home>/shell/<harness>/<shell>`.
//! Install and repair point the links at the runtime that answers them;
//! uninstall, and an install for a harness whose shim is not selected,
//! removes them. The folder's presence is what lets the hook issue host
//! receipts for the harness, so it exists only while the shim is wired.

use std::io;
use std::os::unix::fs::{symlink, DirBuilderExt};
use std::path::{Path, PathBuf};

use crate::shell_shim::{canonical_harness_name, SHIM_DIRECTORY};

/// The shells a harness may be pointed at; the shim knows them by name.
pub(crate) const SHELLS: [&str; 2] = ["bash", "zsh"];

/// The harness's shim folder, or `None` for a name that is not canonical.
pub(crate) fn folder(guard_home: &Path, harness: &str) -> Option<PathBuf> {
    canonical_harness_name(harness).then(|| guard_home.join(SHIM_DIRECTORY).join(harness))
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "not a canonical harness name")
}

/// Points every shim link for `harness` at `runtime`, replacing older links
/// in one rename each, and returns the folder.
pub(crate) fn link(guard_home: &Path, harness: &str, runtime: &Path) -> io::Result<PathBuf> {
    let folder = folder(guard_home, harness).ok_or_else(invalid)?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&folder)?;
    for shell in SHELLS {
        let staged = folder.join(format!(".{shell}.{}", std::process::id()));
        match std::fs::remove_file(&staged) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        symlink(runtime, &staged)?;
        std::fs::rename(&staged, folder.join(shell))?;
    }
    Ok(folder)
}

/// Removes Guard's links for `harness`, then the folder when nothing else
/// is in it. A file Guard did not link is left where it is.
pub(crate) fn unlink(guard_home: &Path, harness: &str) -> io::Result<()> {
    let folder = folder(guard_home, harness).ok_or_else(invalid)?;
    for shell in SHELLS {
        let path = folder.join(shell);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => std::fs::remove_file(&path)?,
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    match std::fs::remove_dir(&folder) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        // Something Guard did not put there keeps the folder.
        Err(_) if folder.is_dir() => Ok(()),
        other => other,
    }
}

#[cfg(test)]
#[path = "shell_shim_links_tests.rs"]
mod tests;
