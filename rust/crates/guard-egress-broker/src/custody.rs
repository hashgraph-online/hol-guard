//! Custody of the box-local certificate authority (GSB-T071).
//!
//! The authority is generated once per install, on the first session that
//! needs it, and kept in the Guard home: `egress-broker/authority-key.der`
//! (PKCS#8) and `egress-broker/authority.der`, both owner-only, in an
//! owner-only directory. Only the resident reads them. A box gets the
//! certificate alone, in a bundle written to its own private directory and
//! named through its environment; the authority is never added to the host's
//! trust store.
//!
//! Files that are linked, owned by another user, writable by another user or
//! unreadable as an authority are not trusted. The broker then generates a
//! fresh authority and replaces them, so a planted authority is never served.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::authority::{Authority, AuthorityError};
use crate::gate::read_private_bytes;

/// The directory inside the Guard home that holds the authority.
pub const CUSTODY_DIRECTORY: &str = "egress-broker";
const KEY_FILE: &str = "authority-key.der";
const CERTIFICATE_FILE: &str = "authority.der";
const MAX_FILE_BYTES: u64 = 8192;

/// The custody directory under `guard_home`.
pub fn custody_directory(guard_home: &Path) -> PathBuf {
    guard_home.join(CUSTODY_DIRECTORY)
}

/// The stored authority, or a new one stored in its place.
pub fn load_or_create(guard_home: &Path) -> Result<Authority, AuthorityError> {
    let directory = custody_directory(guard_home);
    private_directory(&directory).map_err(|_| AuthorityError::Custody)?;
    let (key_path, certificate_path) = (directory.join(KEY_FILE), directory.join(CERTIFICATE_FILE));
    let stored = read_private_bytes(&key_path, MAX_FILE_BYTES)
        .map(zeroize::Zeroizing::new)
        .zip(read_private_bytes(&certificate_path, MAX_FILE_BYTES))
        .and_then(|(key, certificate)| Authority::load(&certificate, &key).ok());
    if let Some(authority) = stored {
        return Ok(authority);
    }
    let authority = Authority::generate()?;
    replace(&key_path, &authority.key_der()).map_err(|_| AuthorityError::Custody)?;
    replace(&certificate_path, authority.certificate_der()).map_err(|_| AuthorityError::Custody)?;
    Ok(authority)
}

/// Create `path` as a new owner-only file without following a link.
pub(crate) fn create_private(path: &Path) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

/// Write `bytes` to a new owner-only file beside `path` and rename it over
/// `path`, so a reader sees the old file or the new one, never a partial one.
/// Each call stages its own file, created exclusively, so two writers never
/// publish or remove each other's staging; only the file this call created
/// is renamed or cleaned up.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let mut attempts = 0;
    let (staged, mut file) = loop {
        let call = NEXT.fetch_add(1, Ordering::Relaxed);
        let staged = path.with_file_name(format!(".{name}.{}.{call}", std::process::id()));
        attempts += 1;
        match create_private(&staged) {
            Ok(file) => break (staged, file),
            // A leftover from an earlier process with the same id: take the next name.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempts < 16 => {}
            Err(error) => return Err(error),
        }
    };
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    match written.and_then(|()| std::fs::rename(&staged, path)) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&staged);
            Err(error)
        }
    }
}

/// Make sure `directory` is a real directory this user owns that no one else
/// can enter, creating it when it is missing.
pub(crate) fn private_directory(directory: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(directory) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    let metadata = std::fs::symlink_metadata(directory)?;
    if !metadata.is_dir() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != nix::unistd::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "custody_tests.rs"]
mod tests;
