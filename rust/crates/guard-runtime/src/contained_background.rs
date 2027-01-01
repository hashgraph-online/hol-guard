//! Work a contained run leaves to a process of its own, so that the run does
//! not wait for it.
//!
//! [`COMMAND`] removes what runs moved aside: undo copies nothing needs any
//! more, and the temporary directories of sessions long idle. It starts only
//! when there is something to remove.

use std::os::unix::process::CommandExt;
use std::path::{absolute, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use guard_command::contained_session_tmp;
use guard_undo_journal::dropped;
use guard_undo_journal::store::Journal;

/// The runtime command that removes what was moved aside, then `<guard home>`.
pub(crate) const COMMAND: &str = "contained-cleanup";

/// A cleanup stops itself after this long. The next run starts another.
const LIMIT: Duration = Duration::from_secs(10 * 60);

/// Start `command` of this runtime in the background. It has its own process
/// group and no streams, and runs at low priority.
pub(crate) fn start(command: &str, paths: &[&Path]) {
    let Ok(runtime) = std::env::current_exe() else {
        return;
    };
    // Only the runtime knows the command; a test binary does not.
    let named = runtime.file_name().and_then(|name| name.to_str());
    if !named.is_some_and(|name| name.starts_with("hol-guard-runtime")) {
        return;
    }
    // The process starts elsewhere, so a relative path would name another place.
    let (Ok(temporary), Ok(paths)) = (
        absolute(std::env::temp_dir()),
        paths.iter().map(absolute).collect::<Result<Vec<_>, _>>(),
    ) else {
        return;
    };
    let _ = Command::new("/usr/bin/nice")
        .args(["-n", "19"])
        .arg(runtime)
        .arg(command)
        .args(paths)
        .env_clear()
        // Where sessions keep their directories depends on it.
        .env("TMPDIR", temporary)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn();
}

/// Starts a cleanup when it goes, if the run moved something aside or found it
/// there. A run makes it before it moves anything, so a run that is refused
/// for want of space still frees some for the next.
pub(crate) struct AfterRun(PathBuf);

impl AfterRun {
    pub(crate) fn new(guard_home: &Path) -> Self {
        Self(guard_home.to_path_buf())
    }
}

impl Drop for AfterRun {
    fn drop(&mut self) {
        let copies = dropped::take_pending();
        let sessions = contained_session_tmp::take_pending();
        if copies || sessions {
            start(COMMAND, &[&self.0]);
        }
    }
}

/// Run a cleanup.
pub(crate) fn run(guard_home: &Path) -> i32 {
    std::thread::spawn(|| {
        std::thread::sleep(LIMIT);
        std::process::exit(1);
    });
    contained_session_tmp::remove_dropped();
    remove_copies(guard_home)
}

/// Remove the undo copies runs moved aside, before returning.
pub(crate) fn remove_copies(guard_home: &Path) -> i32 {
    let removed = Journal::open_existing(guard_home).and_then(|journal| journal.remove_dropped());
    i32::from(removed.is_err())
}

#[cfg(test)]
#[path = "contained_background_tests.rs"]
mod tests;
