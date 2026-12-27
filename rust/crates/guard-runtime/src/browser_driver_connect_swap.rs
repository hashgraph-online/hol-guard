//! Swapping two files in one step, for `browser_driver_connect_write`.
//!
//! Replacing a settings file with a rename discards whatever is at the path at
//! that moment, so an edit the AI tool saves after Guard's last check would be
//! lost without a trace. Swapping instead leaves the displaced file under the
//! temporary name, where the writer can compare it with the preview and swap
//! back. macOS and Linux swap atomically; elsewhere, or on a filesystem that
//! cannot, `exchange` answers `Ok(false)` and the caller falls back to a rename.

use std::io;
use std::path::Path;

/// Whether this platform can swap files at all.
pub(in super::super) const SWAPS: bool = cfg!(any(target_os = "macos", target_os = "linux"));

/// Swap `left` and `right` atomically. `Ok(false)` when this platform or
/// filesystem cannot swap; nothing was moved then.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn exchange(left: &Path, right: &Path) -> io::Result<bool> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    use rustix::io::Errno;
    match renameat_with(CWD, left, CWD, right, RenameFlags::EXCHANGE) {
        Ok(()) => Ok(true),
        Err(error) if [Errno::INVAL, Errno::NOTSUP, Errno::NOSYS].contains(&error) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(super) fn exchange(_left: &Path, _right: &Path) -> io::Result<bool> {
    Ok(false)
}
