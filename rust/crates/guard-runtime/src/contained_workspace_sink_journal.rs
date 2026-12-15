//! The undo journal for a contained workspace run (GSB-T130, GSB-T133).
//!
//! Every change a box makes inside the workspace is kept before it lands, so
//! `hol-guard undo restore` can bring the old state back. macOS boxes write
//! in place, so the journal snapshots the workspace before the run and keeps
//! only what changed. Linux boxes write to an overlay, so the journal keeps
//! the paths the overlay names before the copy back applies them.
//!
//! A change the journal cannot keep is held: on macOS the command does not
//! run, and on Linux none of its changes reach the workspace. A journal that
//! cannot be opened or written holds the same way.

use std::path::Path;

use guard_undo_journal::capture::{keep_named, Depth, Named};
use guard_undo_journal::record::Origin;
use guard_undo_journal::retention::{prepare, Retention};
use guard_undo_journal::snapshot::Snapshot;
use guard_undo_journal::store::Journal;
use guard_undo_journal::{Budget, JournalError};

use super::Failure;

pub(super) const UNDO_JOURNAL_HELD: &str = "undo_journal_held";
const NOT_RUN: &str = "Guard could not keep an undo copy of what this command would change, \
     so the command did not run.";
#[cfg(any(target_os = "linux", test))]
const NOT_APPLIED: &str = "Guard could not keep an undo copy of what this command changed, \
     so none of its changes were applied to the workspace.";
const NOT_SETTLED: &str = "The command ran, but Guard could not finish its undo record, so \
     its changes may not be restorable.";

/// The journal one contained call writes to.
pub(super) struct Keeper {
    journal: Journal,
    session: String,
}

impl Keeper {
    /// Opens the journal under `guard_home` for `session`, expiring old
    /// records first. A journal short of disk space holds the call.
    pub(super) fn open(guard_home: &Path, session: &str) -> Result<Keeper, Failure> {
        let journal = Journal::open(guard_home).map_err(|error| held(&error, NOT_RUN))?;
        prepare(&journal, Retention::default()).map_err(|error| held(&error, NOT_RUN))?;
        Ok(Keeper {
            journal,
            session: session.to_owned(),
        })
    }

    /// Snapshots `root` before a run that writes in place.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub(super) fn snapshot(&self, root: &Path) -> Result<Snapshot, Failure> {
        let writer = self
            .journal
            .begin(&self.session, root, Origin::Run)
            .map_err(|error| held(&error, NOT_RUN))?;
        Snapshot::take(writer, root, Budget::default()).map_err(|error| held(&error, NOT_RUN))
    }

    /// Keeps what the run changed since `snapshot`. The run has already
    /// happened, so a failure here only reports that its record is missing.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub(super) fn settle(snapshot: Snapshot) -> Result<(), Failure> {
        snapshot
            .settle()
            .map(|_| ())
            .map_err(|error| held(&error, NOT_SETTLED))
    }

    /// Keeps every path `changes` names under `root`, before an overlay
    /// applies them. An empty change list keeps nothing.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn keep_overlay(
        &self,
        root: &Path,
        changes: &[guard_command::restricted_pytest::OverlayChange],
        message: &'static str,
    ) -> Result<(), Failure> {
        use std::os::unix::ffi::OsStrExt;
        let named: Vec<Named> = changes
            .iter()
            .map(|change| Named {
                path: change.path.as_os_str().as_bytes().to_vec(),
                depth: if change.whole {
                    Depth::Tree
                } else {
                    Depth::Entry
                },
            })
            .collect();
        if named.is_empty() {
            return Ok(());
        }
        let mut writer = self
            .journal
            .begin(&self.session, root, Origin::Run)
            .map_err(|error| held(&error, message))?;
        keep_named(&mut writer, root, &named, Budget::default())
            .map_err(|error| held(&error, message))?;
        writer
            .commit()
            .map(|_| ())
            .map_err(|error| held(&error, message))
    }
}

/// Runs `run`, a box that writes `root` in place, between a snapshot and
/// its settling. Without a keeper the run is not journaled: the runtime's
/// own probes write nothing in the workspace.
#[cfg(not(target_os = "linux"))]
pub(super) fn around<T>(
    keeper: Option<&Keeper>,
    root: &Path,
    run: impl FnOnce() -> Result<T, Failure>,
) -> Result<T, Failure> {
    let Some(keeper) = keeper else {
        return run();
    };
    let snapshot = keeper.snapshot(root)?;
    let ran = run();
    let settled = Keeper::settle(snapshot);
    let value = ran?;
    settled.map(|()| value)
}

/// Keeps the paths the overlay's upper layers name: the workspace's, and a
/// linked worktree's shared Git directory's. A layer the copy back refuses
/// keeps nothing: the copy back then fails on its own and applies nothing.
#[cfg(target_os = "linux")]
pub(super) fn keep_layers(
    keeper: Option<&Keeper>,
    layers: &[(std::path::PathBuf, std::path::PathBuf)],
) -> Result<(), Failure> {
    let Some(keeper) = keeper else {
        return Ok(());
    };
    for (upper, root) in layers {
        let Some(changes) = guard_command::restricted_pytest::overlay_changes(upper, root) else {
            return Ok(());
        };
        keeper.keep_overlay(root, &changes, NOT_APPLIED)?;
    }
    Ok(())
}

/// The failure a journal error becomes. It names the limit, never a path.
fn held(error: &JournalError, message: &str) -> Failure {
    let detail = match error {
        JournalError::OverBudget(limit) => format!(" ({} limit)", limit.id()),
        JournalError::Unavailable(_) => String::new(),
    };
    Failure::new(UNDO_JOURNAL_HELD, format!("{message}{detail}"))
}

#[cfg(test)]
#[path = "contained_workspace_sink_journal_tests.rs"]
mod tests;
