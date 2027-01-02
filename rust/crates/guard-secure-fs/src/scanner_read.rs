//! Bounded scanner read, sharing the existing descriptor/handle-bound walker.
use super::secure_open;
use std::{
    fs,
    io::{self, Read},
    path::Path,
};
fn changed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "scanner file identity changed")
}
fn map_open(e: secure_open::SecureOpenError) -> io::Error {
    match e {
        #[cfg(any(unix, windows))]
        secure_open::SecureOpenError::Io(e) => e,
        secure_open::SecureOpenError::PathChanged => changed(),
    }
}
pub fn read_scanner_within_root(
    root: &Path,
    candidate: &Path,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut file = open_scanner_within_root(root, candidate, max_bytes)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(changed());
    }
    Ok(bytes)
}

/// Open the same bounded scanner file with descriptor identity verified.
/// The returned reader stops after max_bytes + 1; callers must refuse a fully consumed limit.
pub fn open_scanner_within_root(
    root: &Path,
    candidate: &Path,
    max_bytes: usize,
) -> io::Result<io::Take<fs::File>> {
    let canonical_root = fs::canonicalize(root)?;
    let observed = fs::symlink_metadata(candidate)?;
    if !observed.is_file() || observed.len() > max_bytes as u64 {
        return Err(changed());
    }
    let path = fs::canonicalize(candidate)?;
    if !path.starts_with(&canonical_root) {
        return Err(changed());
    }
    #[cfg(windows)]
    let (before_id, _links) = guard_runtime_windows_process::regular_file_id(candidate, false)?;
    let file = secure_open::secure_open(candidate, &path).map_err(map_open)?;
    let actual = file.metadata()?;
    if !actual.is_file() || actual.len() > max_bytes as u64 {
        return Err(changed());
    }
    let current = fs::symlink_metadata(candidate)?;
    if !current.is_file() || fs::canonicalize(candidate)? != path {
        return Err(changed());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (observed.dev(), observed.ino()) != (actual.dev(), actual.ino())
            || (current.dev(), current.ino()) != (actual.dev(), actual.ino())
        {
            return Err(changed());
        }
    }
    #[cfg(windows)]
    {
        let (current_id, _links) =
            guard_runtime_windows_process::regular_file_id(candidate, false)?;
        let handle_id = guard_runtime_windows_process::handle_file_id(&file)?;
        if before_id != handle_id || current_id != handle_id {
            return Err(changed());
        }
    }
    Ok(file.take((max_bytes as u64).saturating_add(1)))
}
