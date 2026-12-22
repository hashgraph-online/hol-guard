//! The marker and sentinel a macOS run's profile names (GSB-T051), and the
//! sweep that ends every process its box still holds once the run is over.
//!
//! Killing the run's process group ends each process that stayed in it. One
//! that called `setsid` left the group and would keep running in the box,
//! able to write to the workspace after the call returned and after the
//! journal closed. The profile lets the box read the marker and not the
//! sentinel, and `guard_seatbelt::BoxMarks` finds the processes that answer
//! that way. Both files are created here, owner-only, in a directory of the
//! Guard home the box cannot write, and removed when the run ends.

use std::path::Path;
#[cfg(target_os = "macos")]
use std::{
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    time::{Duration, SystemTime},
};

#[cfg(target_os = "macos")]
const DIRECTORY: &str = "contained-runs";
/// Marks a run left behind when it was killed are removed after this long.
#[cfg(target_os = "macos")]
const STALE_AFTER: Duration = Duration::from_secs(24 * 60 * 60);
#[cfg(target_os = "macos")]
pub(super) const ENDED_NOTE: &str = "HOL Guard ended processes this command left running in its sandbox, because a contained command's processes end when it does; start a long-running process as a background task of its own instead.";

#[cfg(target_os = "macos")]
pub(super) struct Marks {
    marker: PathBuf,
    sentinel: PathBuf,
    check: guard_seatbelt::BoxMarks,
}

#[cfg(target_os = "macos")]
impl Marks {
    /// Marks for one run, or the failure that stops it: a run whose box
    /// could not be swept is not started.
    pub(super) fn for_run(guard_home: &Path) -> super::Outcome<Self> {
        Self::create(guard_home).ok_or_else(|| {
            super::Failure::new(
                super::SANDBOX_UNAVAILABLE,
                "The workspace sandbox directory is unavailable.",
            )
        })
    }

    /// New marks for one run under `guard_home`. `None` when the directory
    /// or either file cannot be made as a plain owner-only entry.
    pub(super) fn create(guard_home: &Path) -> Option<Self> {
        let directory = guard_home.join(DIRECTORY);
        match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => return None,
        }
        if !std::fs::symlink_metadata(&directory).ok()?.is_dir() {
            return None;
        }
        let directory = std::fs::canonicalize(&directory).ok()?;
        remove_stale(&directory);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?
            .as_nanos();
        let name = format!("{}-{nanos}", std::process::id());
        let marker = directory.join(format!("{name}.marker"));
        let sentinel = directory.join(format!("{name}.sentinel"));
        create_file(&marker)?;
        let Some(()) = create_file(&sentinel) else {
            let _ = std::fs::remove_file(&marker);
            return None;
        };
        let Some(check) = guard_seatbelt::BoxMarks::new(&marker, &sentinel) else {
            let _ = std::fs::remove_file(&marker);
            let _ = std::fs::remove_file(&sentinel);
            return None;
        };
        Some(Self {
            marker,
            sentinel,
            check,
        })
    }

    /// The paths as the profile request carries them.
    pub(super) fn marker(&self) -> Option<String> {
        Some(super::wire_path(&self.marker))
    }

    pub(super) fn sentinel(&self) -> Option<String> {
        Some(super::wire_path(&self.sentinel))
    }

    /// End every process the run's box still holds, and tell the agent
    /// when there were any.
    pub(super) fn end_all(&self, output: &super::output::Shaping) {
        if self.check.end_all() > 0 {
            output.err(format!("\n[HOL Guard] {ENDED_NOTE}\n").as_bytes());
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for Marks {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.marker);
        let _ = std::fs::remove_file(&self.sentinel);
    }
}

#[cfg(target_os = "macos")]
fn create_file(path: &Path) -> Option<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()
        .map(drop)
}

#[cfg(target_os = "macos")]
/// Remove marks older than `STALE_AFTER`: a run killed outright never
/// removed its own.
fn remove_stale(directory: &Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let stale = entry
            .metadata()
            .ok()
            .filter(std::fs::Metadata::is_file)
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > STALE_AFTER);
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Marks for a launcher outside this runtime, which closes them itself. `Err`
/// when they cannot be made.
#[cfg(target_os = "macos")]
pub(crate) fn open_for_launcher(guard_home: &Path) -> Result<(PathBuf, PathBuf), ()> {
    let mut marks = Marks::create(guard_home).ok_or(())?;
    Ok((
        std::mem::take(&mut marks.marker),
        std::mem::take(&mut marks.sentinel),
    ))
}

/// End what that launcher's box still holds and remove its marks, when they
/// are marks of this Guard home.
#[cfg(target_os = "macos")]
pub(crate) fn close_for_launcher(guard_home: &Path, marker: &Path, sentinel: &Path) {
    let directory = std::fs::canonicalize(guard_home.join(DIRECTORY)).ok();
    let own = |mark: &Path| directory.is_some() && mark.parent() == directory.as_deref();
    if !own(marker) || !own(sentinel) {
        return;
    }
    if let Some(check) = guard_seatbelt::BoxMarks::new(marker, sentinel) {
        check.end_all();
    }
    let _ = std::fs::remove_file(marker);
    let _ = std::fs::remove_file(sentinel);
}

/// No other host names the processes a profile holds: its run's own
/// process group is all that ends with it.
#[cfg(not(target_os = "macos"))]
pub(super) struct Marks;

#[cfg(not(target_os = "macos"))]
impl Marks {
    pub(super) fn for_run(_guard_home: &Path) -> super::Outcome<Self> {
        Ok(Self)
    }

    pub(super) fn marker(&self) -> Option<String> {
        None
    }

    pub(super) fn sentinel(&self) -> Option<String> {
        None
    }

    pub(super) fn end_all(&self, _output: &super::output::Shaping) {}
}

#[cfg(all(test, target_os = "macos"))]
#[path = "contained_workspace_sink_box_marks_tests.rs"]
mod tests;
