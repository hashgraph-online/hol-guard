//! Reading and writing an AI tool's settings file for `browser_driver_connect`.
//!
//! A settings file that is a link is refused, so Guard never writes wherever
//! the link points. The earlier file is copied into the Guard home first. The
//! new file is written beside the old one and swapped into place in one step
//! (`browser_driver_connect_swap.rs`); the file it displaced must still be the
//! one the preview read, or it is swapped back and the write is refused, so an
//! edit the AI tool saved after Guard's last check is never lost. Where the
//! platform cannot swap, the file is read again right before a rename. The
//! result is read back. A new file is linked into place, which fails if
//! another program created the file in between.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cloud_actions_host_apply::files;

#[path = "browser_driver_connect_swap.rs"]
mod swap;
pub(super) use swap::SWAPS;

/// A refusal shown to the person: a stable code and a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

impl Failure {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

const NEW_FILE_MODE: u32 = 0o600;
/// Most earlier copies kept per AI tool.
const KEPT_BACKUPS: usize = 8;

fn io_failure(code: &'static str, path: &Path, error: &std::io::Error) -> Failure {
    Failure::new(
        code,
        format!("{} could not be used ({error}).", path.display()),
    )
}

pub(super) fn changed(path: &Path) -> Failure {
    Failure::new(
        "settings_changed",
        format!(
            "{} changed after the preview. Review the new preview and confirm again.",
            path.display()
        ),
    )
}

fn refuse_link(path: &Path) -> Result<(), Failure> {
    if files::is_link(path) {
        return Err(Failure::new(
            "settings_link",
            format!(
                "{} is a link, so Guard does not write it. Add the entry yourself from the preview.",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// The file's bytes, `None` when it does not exist. The read is bounded and
/// refuses anything but a regular file, as the Cloud actions write does.
pub(crate) fn read_settings(path: &Path) -> Result<Option<Vec<u8>>, Failure> {
    refuse_link(path)?;
    files::read_bounded(path).map_err(|message| Failure::new("settings_unreadable", message))
}

pub(crate) struct Write<'a> {
    pub(crate) path: &'a Path,
    pub(crate) guard_home: &'a Path,
    pub(crate) harness: &'a str,
    pub(crate) before: Option<&'a [u8]>,
    pub(crate) after: &'a [u8],
    /// Refuse where the file cannot be swapped in one step, instead of a rename
    /// that could discard an edit saved in between.
    pub(crate) must_swap: bool,
}

fn stamp() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!("{nanos:020}-{}", std::process::id())
}

/// The settings file's permission bits, kept on the rewritten file.
fn mode_of(path: &Path) -> u32 {
    files::file_mode(path).map_or(NEW_FILE_MODE, |mode| mode & 0o777)
}

/// Write `bytes` beside `path` and move them into place.
fn write_private(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let temporary = files::write_temporary(path, bytes, mode)?;
    let moved = files::replace_file(&temporary, path);
    let _ = files::remove_if_present(&temporary);
    moved
}

/// Where earlier copies of one AI tool's settings are kept.
pub(crate) fn backups_dir(guard_home: &Path, harness: &str) -> PathBuf {
    guard_home
        .join("browser")
        .join("connect-backups")
        .join(harness)
}

pub(super) fn save_backup(write: &Write<'_>) -> Result<(), Failure> {
    let Some(before) = write.before else {
        return Ok(());
    };
    let directory = backups_dir(write.guard_home, write.harness);
    let copy = directory.join(format!("{}.bak", stamp()));
    files::private_dir(&directory)
        .and_then(|()| write_private(&copy, before, NEW_FILE_MODE))
        .map_err(|error| io_failure("backup_failed", &copy, &error))?;
    prune(&directory);
    Ok(())
}

fn prune(directory: &Path) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let mut copies: Vec<PathBuf> = entries
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "bak"))
        .collect();
    copies.sort();
    let extra = copies.len().saturating_sub(KEPT_BACKUPS);
    for old in copies.into_iter().take(extra) {
        let _ = fs::remove_file(old);
    }
}

/// Write `after` if the file still holds `before`.
pub(crate) fn write_settings(write: &Write<'_>) -> Result<(), Failure> {
    let path = write.path;
    if read_settings(path)?.as_deref() != write.before {
        return Err(changed(path));
    }
    if write.after.len() as u64 > files::MAX_SETTINGS_BYTES {
        return Err(Failure::new(
            "settings_too_large",
            format!(
                "{} would be too large to change safely. Add the entry yourself from the preview.",
                path.display()
            ),
        ));
    }
    save_backup(write)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| io_failure("write_failed", parent, &error))?;
    let mode = if write.before.is_some() {
        mode_of(path)
    } else {
        NEW_FILE_MODE
    };
    let temporary = files::write_temporary(path, write.after, mode)
        .map_err(|error| io_failure("write_failed", path, &error))?;
    let moved = publish(write, &temporary, swap::exchange);
    if !matches!(moved, Err(Kept(_))) {
        let _ = files::remove_if_present(&temporary);
    }
    moved.map_err(Published::into_failure)?;
    files::sync_directory(parent);
    if read_settings(path)?.as_deref() != Some(write.after) {
        return Err(Failure::new(
            "write_not_verified",
            format!("{} did not read back as written.", path.display()),
        ));
    }
    Ok(())
}

/// A failed publication. `Kept` leaves the temporary file in place because it
/// holds another program's version of the settings.
enum Published {
    Failed(Failure),
    Kept(Failure),
}
use Published::{Failed, Kept};

impl Published {
    fn into_failure(self) -> Failure {
        match self {
            Failed(failure) | Kept(failure) => failure,
        }
    }
}

impl From<Failure> for Published {
    fn from(failure: Failure) -> Self {
        Failed(failure)
    }
}

fn publish(
    write: &Write<'_>,
    temporary: &Path,
    exchange: fn(&Path, &Path) -> std::io::Result<bool>,
) -> Result<(), Published> {
    let path = write.path;
    if read_settings(path)?.as_deref() != write.before {
        return Err(changed(path).into());
    }
    let Some(before) = write.before else {
        return match fs::hard_link(temporary, path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(changed(path).into())
            }
            Err(error) => Err(io_failure("write_failed", path, &error).into()),
        };
    };
    let swapped =
        exchange(temporary, path).map_err(|error| io_failure("write_failed", path, &error))?;
    if !swapped && write.must_swap {
        return Err(Failure::new(
            "settings_unwritable",
            format!(
                "Guard changed nothing: this disk cannot replace {} without risking an edit saved \
                 at the same moment. Change the version in that entry by hand, then connect again.",
                path.display()
            ),
        )
        .into());
    }
    if !swapped {
        return files::replace_file(temporary, path)
            .map_err(|error| io_failure("write_failed", path, &error).into());
    }
    // `temporary` now holds the file that was at `path` until the swap.
    // One that cannot be read is another program's, so it is swapped back or kept.
    if read_settings(temporary).is_ok_and(|text| text.as_deref() == Some(before)) {
        return Ok(());
    }
    let restored = exchange(temporary, path).unwrap_or(false)
        && read_settings(temporary).ok().flatten().as_deref() == Some(write.after);
    if restored {
        return Err(changed(path).into());
    }
    Err(Kept(Failure::new(
        "settings_changed",
        format!(
            "{} changed while Guard was writing it. Guard did not delete the other version; \
             it is kept at {}. Compare the two files, then review the new preview.",
            path.display(),
            temporary.display()
        ),
    )))
}

#[cfg(test)]
#[path = "browser_driver_connect_write_tests.rs"]
mod tests;
