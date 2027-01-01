//! The directories a direct-lane request names, spelled as the daemon spells
//! them.

use std::path::{Path, PathBuf};

use guard_command::windows_path_spelling::realpath_spelling;

use crate::claude_hook_bridge_render::py_strip;

/// `Path.resolve()` for a directory that exists. `canonicalize` adds a `\\?\`
/// prefix on Windows that neither the daemon nor the resident's binding
/// carries, so a request that kept it would never name the same home.
pub(crate) fn settled(path: &Path) -> Option<PathBuf> {
    let resolved = std::fs::canonicalize(path).ok()?;
    Some(realpath_spelling(path, resolved))
}

/// The resolved absolute directory the daemon would use for a query value.
/// Relative and `~` paths, and paths that do not resolve, return `None`.
pub(crate) fn resolved_directory(value: &str) -> Option<PathBuf> {
    let stripped = py_strip(value);
    if !names_a_full_path(stripped) {
        return None;
    }
    settled(Path::new(stripped))
}

#[cfg(not(windows))]
fn names_a_full_path(text: &str) -> bool {
    text.starts_with('/')
}

/// A drive and a root: `C:\x` or `C:/x`. A share or a device path, and a path
/// that depends on the current drive, is left to the daemon.
#[cfg(windows)]
fn names_a_full_path(text: &str) -> bool {
    matches!(text.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
}

#[cfg(all(test, windows))]
#[path = "codex_hook_bridge_direct_paths_windows_tests.rs"]
mod windows_tests;
