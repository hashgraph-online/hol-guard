//! Test folders spelled the way an agent sends them.
//!
//! On Windows `std::fs::canonicalize` answers with a `\\?\` path. No agent
//! names its folder that way, `/` does not separate names inside one, and Git
//! reads it as a network host.
use std::io;
use std::path::{Path, PathBuf};

/// The real path of `path`, without the `\\?\` that Windows puts before it.
pub(crate) fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let real = std::fs::canonicalize(path)?;
    match real.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
        Some(plain) if !plain.starts_with("UNC\\") => Ok(PathBuf::from(plain)),
        _ => Ok(real),
    }
}
