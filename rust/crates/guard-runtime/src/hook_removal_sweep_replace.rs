//! Same-directory replacement for native hook cleanup.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::encrypted_secret_store::random_bytes;

/// Write `bytes` beside `path` and rename it over the original, keeping the
/// original's permissions.
pub(super) fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let name = path
        .file_name()
        .ok_or(std::io::ErrorKind::InvalidInput)?
        .to_string_lossy();
    let temporary = parent.join(format!(".{name}.{}.tmp", hex::encode(random_bytes(8))));
    let result = write_temporary(&temporary, bytes, metadata.permissions())
        .and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn write_temporary(
    temporary: &Path,
    bytes: &[u8],
    permissions: fs::Permissions,
) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // Owner-only until the rewrite is complete, as `mkstemp` created it.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(temporary, permissions)
}
