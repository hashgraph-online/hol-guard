//! BPN-T062: the operating system's downloaded-file mark survives the hand-over.
//!
//! The browser marks each file it saves as coming from the internet: the `com.apple.quarantine`
//! attribute on macOS, the `user.xdg.origin.url` and `user.xdg.referrer.url` attributes on Linux
//! and the `Zone.Identifier` stream on Windows. The system reads that mark before it opens the
//! file. A hard link keeps it, since the file is the same. A copy to another volume makes a new
//! file, so the copy carries the mark across or the hand-over fails.

use std::io;
use std::path::Path;

/// Carries the downloaded-file mark of `from` to `to`, a new copy of it. A file with no mark
/// carries none.
pub(crate) fn carry(from: &Path, to: &Path) -> io::Result<()> {
    platform::carry(from, to)
}

/// Whether the file carries the mark the system reads before it opens a file. Linux has no such
/// check, so no file lacks one there.
pub(crate) fn marked(path: &Path) -> io::Result<bool> {
    platform::marked(path)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod platform {
    use std::io;
    use std::path::Path;

    use rustix::fs::{getxattr, setxattr, XattrFlags};
    use rustix::io::Errno;

    #[cfg(target_os = "macos")]
    const NO_MARK: Errno = Errno::NOATTR;
    #[cfg(target_os = "linux")]
    const NO_MARK: Errno = Errno::NODATA;

    #[cfg(target_os = "macos")]
    const MARKS: &[&str] = &["com.apple.quarantine"];
    #[cfg(target_os = "linux")]
    const MARKS: &[&str] = &["user.xdg.origin.url", "user.xdg.referrer.url"];
    /// The largest extended attribute value Linux stores.
    const MAX_MARK: usize = 64 * 1024;

    pub(super) fn marked(path: &Path) -> io::Result<bool> {
        if !cfg!(target_os = "macos") {
            return Ok(true);
        }
        let mut value = vec![0_u8; MAX_MARK];
        match getxattr(path, MARKS[0], &mut value[..]) {
            Ok(length) => Ok(length > 0),
            Err(error) if error == NO_MARK || error == Errno::NOTSUP => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn carry(from: &Path, to: &Path) -> io::Result<()> {
        let mut value = vec![0_u8; MAX_MARK];
        for name in MARKS {
            let length = match getxattr(from, *name, &mut value[..]) {
                Ok(length) => length,
                // A file the browser saved without this mark, or on a volume that keeps no
                // marks, has nothing to carry.
                Err(error) if error == NO_MARK || error == Errno::NOTSUP => continue,
                Err(error) => return Err(error.into()),
            };
            setxattr(to, *name, &value[..length], XattrFlags::empty())?;
        }
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::OsString;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};

    fn stream(path: &Path) -> PathBuf {
        let mut name = OsString::from(path.as_os_str());
        name.push(":Zone.Identifier");
        PathBuf::from(name)
    }

    pub(super) fn marked(path: &Path) -> io::Result<bool> {
        match fs::read(stream(path)) {
            Ok(mark) => Ok(!mark.is_empty()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) fn carry(from: &Path, to: &Path) -> io::Result<()> {
        match fs::read(stream(from)) {
            Ok(mark) => fs::write(stream(to), mark),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod platform {
    use std::io;
    use std::path::Path;

    pub(super) fn marked(_path: &Path) -> io::Result<bool> {
        Ok(false)
    }

    pub(super) fn carry(_from: &Path, _to: &Path) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "download_mark_tests.rs"]
mod tests;
