//! Directory-relative file operations that never follow a link.
//!
//! Every write the journal makes into a workspace goes through a directory
//! descriptor reached one component at a time with `O_NOFOLLOW`, so a link
//! the workspace grew since a record was taken cannot redirect it.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{openat, readlinkat, renameat, AtFlags, OFlag, AT_FDCWD};
use nix::sys::stat::{fchmod, fstatat, mkdirat, FileStat, Mode, SFlag};
use nix::unistd::{symlinkat, unlinkat, UnlinkatFlags};

const DIR_FLAGS: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

/// What a path is, read without following it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Dir,
    Link,
    /// A socket, a device or a pipe: the journal keeps none of these.
    Other,
}

pub(crate) fn name(bytes: &[u8]) -> &OsStr {
    OsStr::from_bytes(bytes)
}

/// Opens a root, an absolute path without `.` or `..`, one component at a
/// time from `/`, so no component of it, not only the last, may be a link.
/// A root that gained a link above it since it was recorded fails with
/// `ELOOP` or `ENOTDIR` instead of opening the tree the link names.
pub(crate) fn open_root(root: &Path) -> nix::Result<OwnedFd> {
    if !root.is_absolute() {
        return Err(Errno::EINVAL);
    }
    let mut current = openat(AT_FDCWD, "/", DIR_FLAGS, Mode::empty())?;
    for part in root.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(part) => {
                current = openat(current.as_fd(), part, DIR_FLAGS, Mode::empty())?;
            }
            _ => return Err(Errno::EINVAL),
        }
    }
    Ok(current)
}

pub(crate) fn open_dir(dir: BorrowedFd<'_>, leaf: &[u8]) -> nix::Result<OwnedFd> {
    openat(dir, name(leaf), DIR_FLAGS, Mode::empty())
}

/// Opens the directory that holds the last component. `Ok(None)` when an
/// ancestor is missing or is not a directory: then the path is not there, and
/// a record of that ancestor covers it.
pub(crate) fn open_parent(root: BorrowedFd<'_>, parts: &[&[u8]]) -> nix::Result<Option<OwnedFd>> {
    let mut current = nix::unistd::dup(root)?;
    for part in &parts[..parts.len().saturating_sub(1)] {
        match open_dir(current.as_fd(), part) {
            Ok(next) => current = next,
            Err(Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP) => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    Ok(Some(current))
}

pub(crate) fn stat(dir: BorrowedFd<'_>, leaf: &[u8]) -> nix::Result<Option<FileStat>> {
    match fstatat(dir, name(leaf), AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::ENOENT) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn kind(stat: &FileStat) -> Kind {
    let format = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT;
    if format == SFlag::S_IFREG {
        Kind::File
    } else if format == SFlag::S_IFDIR {
        Kind::Dir
    } else if format == SFlag::S_IFLNK {
        Kind::Link
    } else {
        Kind::Other
    }
}

/// `st_mode` is `u16` on macOS and `u32` on Linux.
#[allow(clippy::useless_conversion)]
pub(crate) fn mode(stat: &FileStat) -> u32 {
    u32::from(stat.st_mode) & 0o7777
}

pub(crate) fn open_file(dir: BorrowedFd<'_>, leaf: &[u8]) -> nix::Result<File> {
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
    openat(dir, name(leaf), flags, Mode::empty()).map(File::from)
}

pub(crate) fn read_link(dir: BorrowedFd<'_>, leaf: &[u8]) -> nix::Result<Vec<u8>> {
    readlinkat(dir, name(leaf)).map(|target| target.as_bytes().to_vec())
}

/// Removes a path and, for a directory, everything under it, never
/// following a link.
pub(crate) fn remove_tree(dir: BorrowedFd<'_>, leaf: &[u8]) -> nix::Result<()> {
    let Some(found) = stat(dir, leaf)? else {
        return Ok(());
    };
    if kind(&found) != Kind::Dir {
        return unlinkat(dir, name(leaf), UnlinkatFlags::NoRemoveDir);
    }
    let child = open_dir(dir, leaf)?;
    let names: Vec<Vec<u8>> = {
        let mut listing = Dir::from_fd(nix::unistd::dup(child.as_fd())?)?;
        listing
            .iter()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_bytes().to_vec())
            .filter(|entry| entry.as_slice() != b"." && entry.as_slice() != b"..")
            .collect()
    };
    for entry in names {
        remove_tree(child.as_fd(), &entry)?;
    }
    unlinkat(dir, name(leaf), UnlinkatFlags::RemoveDir)
}

/// `mode_t` is `u16` on macOS and `u32` on Linux.
#[allow(clippy::unnecessary_cast)]
pub(crate) fn perm(mode: u32) -> Mode {
    Mode::from_bits_truncate((mode & 0o7777) as nix::libc::mode_t)
}

fn scratch_name() -> Vec<u8> {
    let mut suffix = [0u8; 8];
    let _ = getrandom::fill(&mut suffix);
    format!(".guard-undo-{}", hex::encode(suffix)).into_bytes()
}

/// Replaces `leaf` with a regular file holding `source`'s bytes, through an
/// exclusive scratch file renamed into place. A directory at `leaf` is
/// removed first.
pub(crate) fn replace_file(
    dir: BorrowedFd<'_>,
    leaf: &[u8],
    source: &mut impl Read,
    mode: u32,
) -> io::Result<()> {
    let scratch = scratch_name();
    let flags =
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut file = File::from(openat(
        dir,
        name(&scratch),
        flags,
        Mode::from_bits_truncate(0o600),
    )?);
    let written = io::copy(source, &mut file)
        .and_then(|_| file.sync_all())
        .and_then(|()| fchmod(file.as_fd(), perm(mode)).map_err(io::Error::from));
    drop(file);
    let placed = written.and_then(|()| place(dir, &scratch, leaf));
    if placed.is_err() {
        let _ = unlinkat(dir, name(&scratch), UnlinkatFlags::NoRemoveDir);
    }
    placed
}

/// Replaces `leaf` with a link to `target`.
pub(crate) fn replace_link(dir: BorrowedFd<'_>, leaf: &[u8], target: &[u8]) -> io::Result<()> {
    let scratch = scratch_name();
    symlinkat(name(target), dir, name(&scratch))?;
    let placed = place(dir, &scratch, leaf);
    if placed.is_err() {
        let _ = unlinkat(dir, name(&scratch), UnlinkatFlags::NoRemoveDir);
    }
    placed
}

/// Makes `leaf` a directory with `mode`, replacing anything else there.
pub(crate) fn ensure_dir(dir: BorrowedFd<'_>, leaf: &[u8], mode: u32) -> io::Result<()> {
    match stat(dir, leaf)? {
        Some(found) if kind(&found) == Kind::Dir => {}
        Some(_) => {
            unlinkat(dir, name(leaf), UnlinkatFlags::NoRemoveDir)?;
            mkdirat(dir, name(leaf), Mode::from_bits_truncate(0o700))?;
        }
        None => mkdirat(dir, name(leaf), Mode::from_bits_truncate(0o700))?,
    }
    let opened = open_dir(dir, leaf)?;
    fchmod(opened.as_fd(), perm(mode))?;
    Ok(())
}

fn place(dir: BorrowedFd<'_>, scratch: &[u8], leaf: &[u8]) -> io::Result<()> {
    if stat(dir, leaf)?.is_some_and(|found| kind(&found) == Kind::Dir) {
        remove_tree(dir, leaf)?;
    }
    renameat(dir, name(scratch), dir, name(leaf))?;
    Ok(())
}
