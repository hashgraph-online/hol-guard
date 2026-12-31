//! Windows file access for the package context: which failures mean "absent",
//! how a file is opened without following a link, what identifies it while it
//! is read, and how a path resolves.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::fs::ResolveError;
use super::windows_paths::{model, native};

const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PATH_NOT_FOUND: i32 = 3;
const ERROR_INVALID_NAME: i32 = 123;
const ERROR_BAD_PATHNAME: i32 = 161;
const ERROR_DIRECTORY: i32 = 267;
const ERROR_CANT_RESOLVE_FILENAME: i32 = 1921;

/// The counterpart of `ENOENT`, `ENOTDIR` and `ELOOP`. A refused or
/// unreachable path is not absent.
pub(super) fn absent_error(code: i32) -> bool {
    matches!(
        code,
        ERROR_FILE_NOT_FOUND
            | ERROR_PATH_NOT_FOUND
            | ERROR_INVALID_NAME
            | ERROR_BAD_PATHNAME
            | ERROR_DIRECTORY
            | ERROR_CANT_RESOLVE_FILENAME
    )
}

/// Open `path` for reading without following a link in its last component.
///
/// A reparse point that is not a link, such as a synced file kept online, has
/// to be opened normally before its bytes can be read; the second handle must
/// then name the same file.
pub(super) fn open_unlinked(path: &Path) -> io::Result<File> {
    let unlinked = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = unlinked.metadata()?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(unlinked);
    }
    let changed = || io::Error::new(io::ErrorKind::InvalidData, "path is a link");
    if metadata.file_type().is_symlink() {
        return Err(changed());
    }
    let followed = File::open(path)?;
    let id = guard_runtime_windows_process::handle_file_id;
    if id(&followed)? != id(&unlinked)? {
        return Err(changed());
    }
    Ok(followed)
}

/// File id, size, last write and creation time.
pub(super) type FileState = (String, u64, u64, u64);

pub(super) fn file_state(file: &File, metadata: &Metadata) -> io::Result<FileState> {
    Ok((
        guard_runtime_windows_process::handle_file_id(file)?.to_hex(),
        metadata.file_size(),
        metadata.last_write_time(),
        metadata.creation_time(),
    ))
}

/// `Path.resolve(strict)` for a normalised absolute model path.
///
/// Windows drops `..` before it follows links, so the caller normalises first.
/// The longest existing prefix gets its on-disk spelling, with links, short
/// names and mapped drives resolved; what does not exist is kept as written.
pub(super) fn resolve(path: &str, strict: bool) -> Result<String, ResolveError> {
    let mut existing = PathBuf::from(native(path).ok_or(ResolveError::Os)?);
    let mut missing: Vec<String> = Vec::new();
    loop {
        match fs::canonicalize(&existing) {
            Ok(resolved) => {
                let resolved = resolved.to_str().and_then(model).ok_or(ResolveError::Os)?;
                let mut text = resolved.trim_end_matches('/').to_owned();
                for name in missing.iter().rev() {
                    text.push('/');
                    text.push_str(name);
                }
                return Ok(text);
            }
            Err(error) if !strict && error.raw_os_error().is_some_and(absent_error) => {
                let name = existing
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or(ResolveError::Os)?
                    .to_owned();
                missing.push(name);
                if !existing.pop() {
                    return Err(ResolveError::Os);
                }
            }
            Err(_) => return Err(ResolveError::Os),
        }
    }
}
