//! Taking a copy-back back.
use super::change_set::Change;
use super::copy_back::{folder_identity, perform, Planned, Stopped, Watch};
use super::live::{Seen, View, Weight};
use super::streams::carries_more;
use super::{git_data, Hold, Result};
use crate::bound_fs::{relative_components, Directory};
use crate::windows::publish_changes::aliased;
use guard_undo_journal::record::{decode, Origin};
use guard_undo_journal::write_ahead::{Kept, State};
use guard_undo_journal::{Budget, JournalError};
use std::path::{Path, PathBuf};

/// What a restore did.
#[derive(Debug, Default)]
pub struct Restored {
    /// The restore's own record, which can be restored in turn. Absent when
    /// nothing was put back.
    pub call: Option<String>,
    /// Live paths put back as they were.
    pub restored: Vec<PathBuf>,
    /// Live paths that hold neither what they held before nor what the run
    /// wrote, or a directory that has gained entries, or a path that holds
    /// data beside its content. They are not touched.
    pub left_alone: Vec<PathBuf>,
    /// Changed live paths in directories a build recreates. What they held
    /// was not kept, so they stay as the run left them.
    pub rebuildable: Vec<PathBuf>,
}

/// Puts back what the copy-back recorded as `call` changed, newest first. A
/// path is restored only while it still holds exactly what the copy-back
/// wrote. The state it replaces is recorded first.
///
/// `roots` are the workspace roots the caller is restoring. The record says
/// which roots it changed, but it is only a file: when it names any other
/// directory, nothing is restored. The same goes for another folder that now
/// stands at a recorded path.
pub fn restore(
    journal: &Path,
    call: &str,
    roots: &[PathBuf],
    budget: &Budget,
) -> std::result::Result<Restored, Stopped> {
    restore_watched(journal, call, roots, budget, &mut |_| Ok(()))
}

pub(super) fn restore_watched(
    journal: &Path,
    call: &str,
    roots: &[PathBuf],
    budget: &Budget,
    watch: Watch<'_>,
) -> std::result::Result<Restored, Stopped> {
    let kept = Kept::load(journal, call).map_err(Hold::from)?;
    let mut live = Vec::new();
    let identities = &kept.record.identities;
    if identities.len() != kept.record.roots.len() {
        return Err(Hold::OtherWorkspace.into());
    }
    for (root, recorded) in known_roots(&kept.record.roots, roots)?
        .into_iter()
        .zip(identities)
    {
        let directory = Directory::open(&root).map_err(Hold::from)?;
        if folder_identity(&directory)? != *recorded {
            return Err(Hold::OtherWorkspace.into());
        }
        live.push((root, directory));
    }
    let mut views: Vec<View<'_>> = live.iter().map(|(_, root)| View::new(root)).collect();
    let mut result = Restored::default();
    let landed = kept.landed();
    let mut planned = Vec::new();
    let mut sources = Vec::new();
    for (index, step) in kept.record.steps.iter().enumerate().rev() {
        let path = path(&step.path)?;
        let change = Change {
            path,
            before: step.after.clone(),
            after: step.before.clone(),
        };
        let view = &mut views[step.root];
        let now = view.state(&change.path);
        // Already what it was: never applied, or put back since.
        if now == Seen::Known(change.after.clone()) {
            continue;
        }
        let named = live[step.root].0.join(&change.path);
        if step.rebuildable {
            result.rebuildable.push(named);
            continue;
        }
        let restorable = landed[index]
            && (change.before == State::Absent
                || !carries_more(&live[step.root].1, &change).unwrap_or(true));
        // Weighed last, because the view counts what it passes as done.
        if restorable && view.weigh(&change) == Weight::Apply {
            result.restored.push(named);
            sources.push(index);
            planned.push(Planned {
                root: step.root,
                change,
                rebuildable: false,
            });
        } else {
            result.left_alone.push(named);
        }
    }
    drop(views);
    result.call = perform(
        Origin::Restore,
        &live,
        &planned,
        journal,
        budget,
        &|index| Ok(kept.prior(sources[index])?),
        watch,
    )?;
    Ok(result)
}

/// The caller's own spelling of every recorded root. Each recorded root must
/// be one of the caller's, and no two may be the same. Only the caller's
/// paths are opened.
fn known_roots(recorded: &[String], known: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let known = known
        .iter()
        .map(|root| Ok((root.canonicalize()?, root)))
        .collect::<Result<Vec<_>>>()?;
    let mut found: Vec<PathBuf> = Vec::new();
    for root in recorded {
        let canonical = field(root)?
            .canonicalize()
            .map_err(|_| Hold::OtherWorkspace)?;
        let (_, root) = known
            .iter()
            .find(|(known, _)| *known == canonical)
            .ok_or(Hold::OtherWorkspace)?;
        if found.contains(root) {
            return Err(Hold::OtherWorkspace);
        }
        found.push(root.to_path_buf());
    }
    Ok(found)
}

fn invalid() -> Hold {
    Hold::Journal(JournalError::Unavailable("a record is not valid"))
}

fn field(text: &str) -> Result<PathBuf> {
    decode(text)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(PathBuf::from)
        .ok_or_else(invalid)
}

/// A recorded path holds only names a copy-back writes.
fn path(text: &str) -> Result<PathBuf> {
    let path = field(text)?;
    let parts = relative_components(&path).map_err(|_| invalid())?;
    if parts.is_empty() || parts.iter().any(|part| aliased(part)) || git_data(&path) {
        return Err(invalid());
    }
    Ok(parts.iter().collect())
}
