//! Platform-specific access confined to the private hook-removal receipt directory.

use std::fs::File;
use std::io;

use super::{Receipt, MAX_BYTES};

#[cfg(unix)]
pub(super) type Directory = File;

#[cfg(windows)]
pub(super) type Directory = guard_runtime_windows_process::PrivateDirectoryBinding;

#[cfg(unix)]
pub(super) fn directory(receipt: &Receipt, create: bool) -> io::Result<Directory> {
    use nix::fcntl::{open, openat, OFlag};
    use nix::sys::stat::{mkdirat, Mode};
    use std::os::unix::fs::MetadataExt;

    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let uid = nix::unistd::geteuid().as_raw();
    let root = File::from(open(&receipt.root, flags, Mode::empty())?);
    let status = root.metadata()?;
    if status.uid() != uid || status.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let name = receipt
        .directory
        .file_name()
        .ok_or(io::ErrorKind::InvalidInput)?;
    if create {
        match mkdirat(&root, name, Mode::from_bits_truncate(0o700)) {
            Ok(()) | Err(nix::errno::Errno::EEXIST) => root.sync_all()?,
            Err(error) => return Err(error.into()),
        }
    }
    let directory = File::from(openat(&root, name, flags, Mode::empty())?);
    let status = directory.metadata()?;
    if status.uid() != uid || status.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(directory)
}

#[cfg(unix)]
pub(super) fn create_file(
    _receipt: &Receipt,
    directory: &Directory,
    name: &str,
) -> io::Result<File> {
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::Mode;

    let flags =
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    Ok(File::from(openat(
        directory,
        name,
        flags,
        Mode::from_bits_truncate(0o600),
    )?))
}

#[cfg(unix)]
pub(super) fn read_file(directory: &Directory, name: &str) -> io::Result<File> {
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::Mode;
    use std::os::unix::fs::MetadataExt;

    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
    let file = File::from(openat(directory, name, flags, Mode::empty())?);
    let status = file.metadata()?;
    if !status.is_file()
        || status.uid() != nix::unistd::geteuid().as_raw()
        || status.mode() & 0o077 != 0
        || status.nlink() != 1
        || status.len() > MAX_BYTES
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

#[cfg(unix)]
pub(super) fn sync_directory(directory: &Directory) -> io::Result<()> {
    directory.sync_all()
}

#[cfg(unix)]
pub(super) fn remove_file(directory: &Directory, name: &str, bytes: &[u8]) -> io::Result<()> {
    use nix::unistd::{unlinkat, UnlinkatFlags};

    if super::bounded_content(read_file(directory, name)?)? != bytes {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(unlinkat(directory, name, UnlinkatFlags::NoRemoveDir)?)
}

#[cfg(windows)]
pub(super) fn directory(receipt: &Receipt, create: bool) -> io::Result<Directory> {
    use crate::resident_state::{ensure_private_directory_under, verify_windows_private_file};
    use guard_runtime_windows_process::bind_readonly_directory;

    if create {
        ensure_private_directory_under(&receipt.directory, &receipt.root, true)
            .map_err(io::Error::other)?;
    }
    let parent = bind_readonly_directory(&receipt.directory)?;
    verify_windows_private_file(parent.handle()).map_err(io::Error::other)?;
    Ok(parent)
}

#[cfg(windows)]
pub(super) fn create_file(
    receipt: &Receipt,
    directory: &Directory,
    name: &str,
) -> io::Result<File> {
    use crate::resident_state::private_file;

    private_file(&directory.path().join(name), true, &receipt.root).map_err(io::Error::other)
}

#[cfg(windows)]
pub(super) fn read_file(directory: &Directory, name: &str) -> io::Result<File> {
    use guard_runtime_windows_process::is_single_link_handle;
    use std::ffi::OsStr;

    let file = directory.open_private_file(OsStr::new(name))?;
    if !is_single_link_handle(&file)? || file.metadata()?.len() > MAX_BYTES {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

#[cfg(windows)]
pub(super) fn sync_directory(_directory: &Directory) -> io::Result<()> {
    // Private files use write-through creation and are flushed on their
    // writable handles. The ancestry binding holds read-only handles.
    Ok(())
}

#[cfg(windows)]
pub(super) fn remove_file(directory: &Directory, name: &str, bytes: &[u8]) -> io::Result<()> {
    use std::ffi::OsStr;

    if directory.delete_private_file_if_content(OsStr::new(name), bytes)? {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}
