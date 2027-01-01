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

use std::path::{Path, PathBuf};

use guard_undo_journal::capture::{keep_metadata, keep_named, Depth, Named};
use guard_undo_journal::record::Origin;
use guard_undo_journal::retention::{prepare, Retention};
use guard_undo_journal::snapshot::Snapshot;
use guard_undo_journal::store::{new_call_id, CallWriter, Journal, Pin};
use guard_undo_journal::{Budget, JournalError, Limit};

use super::Failure;

pub(super) const UNDO_JOURNAL_HELD: &str = "undo_journal_held";
/// How every message starts when the undo copy stopped a run before it began.
pub(super) const NOT_RUN: &str =
    "Guard could not keep an undo copy of what this command would change, \
     so the command did not run.";
#[cfg(any(target_os = "linux", test))]
const NOT_APPLIED: &str = "Guard could not keep an undo copy of what this command changed, \
     so none of its changes were applied to the workspace.";
const NOT_SETTLED: &str = "The command ran, but Guard could not finish its undo record, so \
     its changes may not be restorable.";

/// The journal one contained call writes to. Every record the call writes,
/// for each root and for each of its launches, carries the call's group, so
/// restoring any of them restores everything the command changed. The keeper
/// pins the journal for as long as it lives, so expiry never removes one of
/// the call's records before the others are written.
pub(super) struct Keeper {
    journal: Journal,
    session: String,
    group: String,
    /// Where a restore writes, when the records are read through a path
    /// that ends with the session.
    restore_root: Option<std::path::PathBuf>,
    guard_home: PathBuf,
    _pin: Pin,
}

/// The call is over: what it no longer needs is removed without it.
impl Drop for Keeper {
    fn drop(&mut self) {
        // Inside the envelope no process outlives the session.
        if self.restore_root.is_none() {
            crate::contained_background::clean_up(&self.guard_home);
        }
    }
}

impl Keeper {
    /// Opens the journal under `guard_home` for `session`, expiring old
    /// records first. A journal short of disk space holds the call. The
    /// session is trimmed the way the egress session's is, so the file
    /// changes and the connections of one run share a journal key.
    pub(super) fn open(guard_home: &Path, session: &str) -> Result<Keeper, Failure> {
        let journal = Journal::open(guard_home).map_err(|error| held(&error, NOT_RUN))?;
        prepare(&journal, Retention::default()).map_err(|error| held(&error, NOT_RUN))?;
        let group = new_call_id().map_err(|error| held(&error, NOT_RUN))?;
        let pin = journal.pin().map_err(|error| held(&error, NOT_RUN))?;
        Ok(Keeper {
            journal,
            session: session.trim().to_owned(),
            group,
            restore_root: None,
            guard_home: guard_home.to_path_buf(),
            _pin: pin,
        })
    }

    /// Records restore to `root`, the tree the records are read from by
    /// another path.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn restoring_to(mut self, root: &Path) -> Self {
        self.restore_root = Some(root.to_path_buf());
        self
    }

    fn begin(&self, root: &Path, message: &str) -> Result<CallWriter, Failure> {
        let mut writer = self
            .journal
            .begin(&self.session, root, Origin::Run)
            .map_err(|error| held(&error, message))?;
        writer.set_group(&self.group);
        if let Some(restore_root) = &self.restore_root {
            writer
                .restore_to(restore_root)
                .map_err(|error| held(&error, message))?;
        }
        Ok(writer)
    }

    /// Snapshots `root` before a run that writes in place. The run's profile
    /// seals the objects of the root's `.git`, so they are not copied.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub(super) fn snapshot(&self, root: &Path) -> Result<Snapshot, Failure> {
        let writer = self.begin(root, NOT_RUN)?;
        Snapshot::take_sealed(writer, Budget::default()).map_err(|error| held(&error, NOT_RUN))
    }

    /// Snapshots the paths of `scope`, relative to `root`, a shared Git
    /// directory, before a run that may write them in place. Nothing in Git
    /// metadata is a rebuildable cache, whatever its name. The run's profile
    /// seals the shared directory's objects, so they are not copied.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub(super) fn snapshot_metadata(
        &self,
        root: &Path,
        scope: &[std::path::PathBuf],
    ) -> Result<Snapshot, Failure> {
        use std::os::unix::ffi::OsStrExt;
        let writer = self.begin(root, NOT_RUN)?;
        let scope = scope
            .iter()
            .map(|path| path.as_os_str().as_bytes().to_vec())
            .collect();
        Snapshot::take_metadata_sealed(writer, scope, Budget::default())
            .map_err(|error| held(&error, NOT_RUN))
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
    /// applies them, in a record not yet committed. `metadata` marks a
    /// shared Git directory, where no name is a rebuildable cache. An empty
    /// change list keeps nothing.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn keep_overlay(
        &self,
        root: &Path,
        changes: &[guard_command::restricted_pytest::OverlayChange],
        metadata: bool,
        message: &'static str,
    ) -> Result<Option<CallWriter>, Failure> {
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
            return Ok(None);
        }
        let mut writer = self.begin(root, message)?;
        let keep = if metadata { keep_metadata } else { keep_named };
        let budget = Budget::default();
        keep(&mut writer, &named, budget).map_err(|error| {
            // A shared Git directory's names are not workspace-relative.
            let file = matches!(error, JournalError::OverBudget(Limit::Bytes) if !metadata)
                .then(|| too_large(root, changes, budget))
                .flatten();
            held_naming(&error, message, file.as_deref())
        })?;
        Ok(Some(writer))
    }
}

/// Runs `run`, a box that writes `root` in place, between a snapshot and
/// its settling. In a linked worktree, `linked_git` names the shared `.git`
/// whose refs, reflogs, objects and admin entry the box may also write; those
/// are snapshotted too, under the same group. Without a keeper the run is not
/// journaled: the runtime's own probes write nothing in the workspace.
#[cfg(not(target_os = "linux"))]
pub(super) fn around<T>(
    keeper: Option<&Keeper>,
    root: &Path,
    linked_git: &serde_json::Value,
    run: impl FnOnce() -> Result<T, Failure>,
) -> Result<T, Failure> {
    use guard_command::contained_stage_clock::{self as clock, Stage};
    let Some(keeper) = keeper else {
        return run();
    };
    // Taking the snapshots prepares the box; settling them tears it down.
    let preparing = clock::start(Stage::Profile);
    let mut snapshots = vec![keeper.snapshot(root)?];
    if let Some((common, scope)) =
        guard_command::restricted_pytest::linked_git_journal_scope(linked_git)
    {
        match keeper.snapshot_metadata(&common, &scope) {
            Ok(snapshot) => snapshots.push(snapshot),
            Err(failure) => {
                // The command never starts, so the workspace snapshot would
                // only restore over edits made after this held request.
                for snapshot in snapshots {
                    let _ = snapshot.discard();
                }
                return Err(failure);
            }
        }
    }
    drop(preparing);
    let ran = run();
    let settling = clock::start(Stage::Teardown);
    let mut settled = Ok(());
    for snapshot in snapshots {
        let result = Keeper::settle(snapshot);
        if settled.is_ok() {
            settled = result;
        }
    }
    drop(settling);
    let value = ran?;
    settled.map(|()| value)
}

/// Keeps the paths the overlay's upper layers name: the workspace's, and a
/// linked worktree's shared Git directory's, which comes after it. The copy
/// back has already checked every layer. No record is committed until every
/// layer is kept, so a layer that cannot be kept leaves no record of the
/// others: none of the changes is applied, and none would be restored.
#[cfg(target_os = "linux")]
pub(super) fn keep_layers(
    keeper: Option<&Keeper>,
    layers: &[(std::path::PathBuf, std::path::PathBuf)],
) -> Result<(), Failure> {
    let Some(keeper) = keeper else {
        return Ok(());
    };
    let mut writers = Vec::new();
    for (index, (upper, root)) in layers.iter().enumerate() {
        let changes = guard_command::restricted_pytest::overlay_changes(upper, root)
            .ok_or_else(|| Failure::new(UNDO_JOURNAL_HELD, NOT_APPLIED))?;
        writers.extend(keeper.keep_overlay(root, &changes, index > 0, NOT_APPLIED)?);
    }
    for writer in writers {
        writer.commit().map_err(|error| held(&error, NOT_APPLIED))?;
    }
    Ok(())
}

/// Keeps the workspace paths a session envelope sync is about to apply,
/// named relative to `root`, and publishes the record before any is
/// applied, so a sync that dies part way is still undoable. [`settle_applied`]
/// then narrows it to what the sync wrote.
#[cfg(target_os = "linux")]
pub(super) fn keep_applied(
    keeper: &Keeper,
    root: &std::path::Path,
    applied: &[std::path::PathBuf],
) -> Result<Option<CallWriter>, Failure> {
    let changes: Vec<_> = applied
        .iter()
        .map(|path| guard_command::restricted_pytest::OverlayChange {
            path: path.clone(),
            whole: true,
        })
        .collect();
    let Some(mut writer) = keeper.keep_overlay(root, &changes, false, NOT_APPLIED)? else {
        return Ok(None);
    };
    writer
        .publish()
        .map_err(|error| held(&error, NOT_APPLIED))?;
    Ok(Some(writer))
}

/// Commits the record [`keep_applied`] published with only the paths the
/// sync wrote, and what is below them. A path the sync left alone, such as
/// one the host changed meanwhile, is not the session's to undo.
#[cfg(target_os = "linux")]
pub(super) fn settle_applied(
    writer: Option<CallWriter>,
    written: &[std::path::PathBuf],
) -> Result<(), Failure> {
    use std::os::unix::ffi::OsStrExt;
    let Some(mut writer) = writer else {
        return Ok(());
    };
    writer.retain(|kept| {
        guard_undo_journal::record::decode(&kept.path).is_some_and(|path| {
            let path = Path::new(std::ffi::OsStr::from_bytes(&path));
            written.iter().any(|done| path.starts_with(done))
        })
    });
    writer
        .commit()
        .map(|_| ())
        .map_err(|error| held(&error, NOT_APPLIED))
}

/// The first file under `changes` that is over the byte limit by itself.
fn too_large(
    root: &Path,
    changes: &[guard_command::restricted_pytest::OverlayChange],
    budget: Budget,
) -> Option<PathBuf> {
    let mut pending: Vec<_> = changes
        .iter()
        .map(|change| (change.path.clone(), change.whole))
        .collect();
    let mut seen = 0;
    while let Some((path, whole)) = pending.pop() {
        seen += 1;
        if seen > budget.entries {
            return None;
        }
        let Ok(metadata) = std::fs::symlink_metadata(root.join(&path)) else {
            continue;
        };
        if metadata.is_file() && metadata.len() > budget.bytes {
            return Some(path);
        }
        if metadata.is_dir() && whole {
            let entries = std::fs::read_dir(root.join(&path)).into_iter().flatten();
            pending.extend(
                entries
                    .flatten()
                    .map(|entry| (path.join(entry.file_name()), true)),
            );
        }
    }
    None
}

/// The failure a journal error becomes. It names the limit, never a path.
fn held(error: &JournalError, message: &str) -> Failure {
    held_naming(error, message, None)
}

/// [`held`], naming the one workspace file that is over the limit. The name
/// reaches only the command's own output: the fixed part, which is all a
/// record digests, leaves it out.
fn held_naming(error: &JournalError, message: &str, file: Option<&Path>) -> Failure {
    let JournalError::OverBudget(limit) = error else {
        return Failure::new(UNDO_JOURNAL_HELD, message);
    };
    let budget = Budget::default();
    let why = match limit {
        Limit::Bytes => format!(
            "The undo copy would be larger than the {} GB limit.",
            budget.bytes >> 30
        ),
        Limit::Entries => format!(
            "It touches more than the {},000 files and folders Guard can keep an undo copy of.",
            budget.entries / 1000
        ),
        Limit::Time => format!(
            "Keeping the undo copy took longer than the {} second limit.",
            budget.time.as_secs()
        ),
        Limit::DiskPressure => "The disk has too little free space for an undo copy.".to_owned(),
    };
    let fixed = format!("{message} {why}");
    // A run that already happened is not one to run again.
    if message == NOT_SETTLED {
        return Failure::new(UNDO_JOURNAL_HELD, fixed);
    }
    let next = match limit {
        Limit::DiskPressure => "Ask the user to free some disk space, then run the command again.",
        Limit::Bytes => {
            "Ask the user to move or delete the large files, or run the command on fewer files."
        }
        Limit::Entries | Limit::Time => {
            "Ask the user to move or delete those files, or run the command on fewer files."
        }
    };
    let mut failure = Failure::new(UNDO_JOURNAL_HELD, format!("{fixed} {next}"));
    if let Some(file) = file {
        let name: String = file
            .to_string_lossy()
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        failure.fixed_part = Some(std::mem::replace(
            &mut failure.message,
            format!(
                "{fixed} The file \"{name}\" is over that limit by itself. Ask the user to move \
                 or delete it, or run the command on fewer files."
            ),
        ));
    }
    failure
}

#[cfg(test)]
#[path = "contained_workspace_sink_journal_tests.rs"]
mod tests;
