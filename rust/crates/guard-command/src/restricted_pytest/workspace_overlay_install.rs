//! Installing one entry from the upper layer: a staged copy moved into
//! place, over the live entry or only onto a free name.

use super::*;

/// Rename `from` to `to` only while nothing is at `to`, so an entry made
/// there meanwhile is never replaced.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(super) fn rename_new(from: &Path, to: &Path) -> std::io::Result<()> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(std::io::Error::from)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
pub(super) fn rename_new(from: &Path, to: &Path) -> std::io::Result<()> {
    if to.symlink_metadata().is_ok() {
        return Err(std::io::ErrorKind::AlreadyExists.into());
    }
    fs::rename(from, to)
}

/// Move a staged entry over `target`, removing a directory there first, or
/// with `exclusive` only onto a free name.
fn commit(staging: &Path, target: &Path, exclusive: bool) -> Result<(), RestrictedPytestError> {
    if exclusive {
        return rename_new(staging, target).map_err(|_| {
            let _ = fs::remove_file(staging);
            failed()
        });
    }
    if target.symlink_metadata().is_ok_and(|lower| lower.is_dir()) {
        if let Err(error) = remove(target) {
            let _ = fs::remove_file(staging);
            return Err(error);
        }
    }
    fs::rename(staging, target).map_err(|_| {
        let _ = fs::remove_file(staging);
        failed()
    })
}

/// Copy the file at `relative` in `upper` over `target`. The source is opened
/// once, without following a link, and its mode and time are read from that
/// handle, so all three describe the same file. Returns the state it
/// installed, hashed from the bytes written.
pub(super) fn copy_file(
    upper: &Path,
    relative: &Path,
    target: &Path,
    exclusive: bool,
) -> Result<String, RestrictedPytestError> {
    let source = open_beneath(upper, relative).map_err(|_| failed())?;
    let metadata = source.metadata().map_err(|_| failed())?;
    let digest = std::cell::RefCell::new(String::new());
    let staging = stage(target, |path| {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(path)?;
        let written = copy_hashing(&source, &mut output).and_then(|hash| {
            output.set_permissions(fs::Permissions::from_mode(metadata.mode() & 0o777))?;
            output.set_times(FileTimes::new().set_modified(metadata.modified()?))?;
            Ok(hash)
        });
        match written {
            Ok(hash) => *digest.borrow_mut() = hash,
            Err(error) => {
                let _ = fs::remove_file(path);
                // Any failure after creation must not read as a name collision.
                return Err(std::io::Error::other(error));
            }
        }
        Ok(())
    })?;
    commit(&staging, target, exclusive)?;
    Ok(format!(
        "file:{:o}:{}",
        metadata.mode() & 0o777,
        digest.into_inner()
    ))
}

pub(super) fn copy_symlink(
    source: &Path,
    target: &Path,
    exclusive: bool,
) -> Result<String, RestrictedPytestError> {
    use sha2::Digest;
    use std::os::unix::ffi::OsStrExt;
    let destination = fs::read_link(source).map_err(|_| failed())?;
    let staging = stage(target, |path| {
        std::os::unix::fs::symlink(&destination, path)
    })?;
    commit(&staging, target, exclusive)?;
    let digest = sha2::Sha256::digest(destination.as_os_str().as_bytes());
    Ok(format!("link:{}", hex::encode(digest)))
}
