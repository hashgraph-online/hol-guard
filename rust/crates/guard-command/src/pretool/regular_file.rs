//! Opening a file a hook review reads out of the tree it reviews.
//!
//! A blocking `open(2)` of a named pipe, or of a symlink to one, waits until
//! a writer appears. A review worker that waits there never returns: it keeps
//! its slot, and once every worker is stuck the resident refuses each hook
//! with `daemon_hook_deadline_exhausted` while it still reports healthy, so
//! `hol-guard repair` finds nothing to fix. Every read a review makes of a
//! file in the tree it reviews (a `.git` pointer, an ignore file, a manifest,
//! a lockfile, a config file) goes through [`open_regular`] or one of the
//! readers built on it, which open without blocking and keep only a regular
//! file.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Opens `path` for reading without blocking on a special file, following
/// symlinks as `open(2)` does. A path that does not resolve to a regular
/// file fails with [`io::ErrorKind::InvalidInput`]; a missing path keeps
/// [`io::ErrorKind::NotFound`].
pub(crate) fn open_regular(path: impl AsRef<Path>) -> io::Result<File> {
    let file = open_nonblocking(path.as_ref())?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ))
    }
}

/// [`std::fs::read`] through [`open_regular`].
pub(crate) fn read_regular(path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// [`std::fs::read_to_string`] through [`open_regular`].
pub(crate) fn read_regular_to_string(path: impl AsRef<Path>) -> io::Result<String> {
    let mut text = String::new();
    open_regular(path)?.read_to_string(&mut text)?;
    Ok(text)
}

/// Opens `path` for reading without waiting on a named pipe, keeping
/// whatever it is. For a caller that reports a special file differently from
/// an unreadable one and so checks the type of the handle itself.
#[cfg(unix)]
pub(crate) fn open_without_waiting(path: impl AsRef<Path>) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK changes nothing for a regular file's reads.
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

/// A Windows named pipe lives in its own namespace, not in a reviewed tree,
/// so an ordinary open cannot wait on one there.
#[cfg(not(unix))]
pub(crate) fn open_without_waiting(path: impl AsRef<Path>) -> io::Result<File> {
    File::open(path)
}

#[cfg(unix)]
fn open_nonblocking(path: &Path) -> io::Result<File> {
    open_without_waiting(path)
}

#[cfg(not(unix))]
fn open_nonblocking(path: &Path) -> io::Result<File> {
    // A Windows named pipe lives in its own namespace, not in a searched
    // tree, so checking the type before opening suffices there.
    if !std::fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    File::open(path)
}

/// Reads `path` as UTF-8 text of at most `max_bytes`, opening it without
/// following a final symlink and without waiting on a named pipe, and
/// checking the opened handle. A file the caller checked first and someone
/// then replaced with a link, a pipe or a larger file fails here instead of
/// being read in its place. Text over `max_bytes` fails rather than being cut
/// to a prefix.
pub(crate) fn read_small_regular_no_follow(path: &Path, max_bytes: u64) -> io::Result<String> {
    let file = open_no_follow(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a small regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file grew past its limit",
        ));
    }
    String::from_utf8(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8"))
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

/// Windows has no `O_NOFOLLOW`. `FILE_FLAG_OPEN_REPARSE_POINT` opens a final
/// link or junction itself instead of its target, and the opened handle's
/// attributes then say it is one, so a link put in place after any earlier
/// check is refused rather than followed.
#[cfg(windows)]
fn open_no_follow(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a link"));
    }
    Ok(file)
}

/// No way to open without following a link elsewhere: nothing is read.
#[cfg(not(any(unix, windows)))]
fn open_no_follow(_path: &Path) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no no-follow open on this platform",
    ))
}
