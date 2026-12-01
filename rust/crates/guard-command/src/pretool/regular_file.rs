//! Opening a file a hook review reads out of the tree it reviews.
//!
//! A blocking `open(2)` of a named pipe, or of a symlink to one, waits until
//! a writer appears. A review worker that waits there never returns: it keeps
//! its slot, and once every worker is stuck the resident refuses each hook
//! with `daemon_hook_deadline_exhausted` while it still reports healthy, so
//! `hol-guard repair` finds nothing to fix. Every read of a `.git` pointer,
//! a `commondir` file or an ignore file in a searched tree goes through
//! [`open_regular`], which opens without blocking and keeps only a regular
//! file.

use std::fs::File;
use std::io;
use std::path::Path;

/// Opens `path` for reading without blocking on a special file, following
/// symlinks as `open(2)` does. A path that does not resolve to a regular
/// file fails with [`io::ErrorKind::InvalidInput`]; a missing path keeps
/// [`io::ErrorKind::NotFound`].
pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    let file = open_nonblocking(path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ))
    }
}

#[cfg(unix)]
fn open_nonblocking(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK changes nothing for a regular file's reads.
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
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
