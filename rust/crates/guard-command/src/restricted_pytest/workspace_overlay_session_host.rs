//! How a session sync tells that the host changed a workspace path since
//! the session started or a sync settled it.

use super::*;

/// Whether the path's status changed at or after `since`, nanoseconds
/// since the epoch. Only the host and a sync write the workspace, and a sync
/// records every path it writes, so an unrecorded path changed since the
/// session started was changed on the host.
pub(super) fn changed_since(path: &Path, since: Option<u64>) -> bool {
    let Some(since) = since else {
        return false;
    };
    path.symlink_metadata().is_ok_and(|metadata| {
        let changed =
            i128::from(metadata.ctime()) * 1_000_000_000 + i128::from(metadata.ctime_nsec());
        changed >= i128::from(since)
    })
}

/// Whether the host may have removed `relative` since the session started
/// or a sync last wrote beside it. A path that existed at launch leaves no
/// trace once the host removes it but its parent's listing.
pub(super) fn host_removed(
    record: &Record,
    relative: &Path,
    workspace: &Path,
    since: Option<u64>,
) -> bool {
    let parent = relative.parent().unwrap_or(Path::new(""));
    host_listed(record, parent, &workspace.join(parent), since)
}

/// Whether the host changed anything below the live directory at
/// `relative` since a sync settled it or, for a path no sync settled, since
/// the session started. Removing or replacing the directory would discard
/// that edit.
///
/// `at` is where the directory is now: its workspace path, or where a sync
/// moved it aside.
pub(super) fn host_changed_below(
    record: &Record,
    relative: &Path,
    at: &Path,
    since: Option<u64>,
    budget: &mut usize,
) -> Result<bool, RestrictedPytestError> {
    // A recorded path the host removed leaves nothing to walk.
    for path in recorded_below(record, relative) {
        *budget = budget.checked_sub(1).ok_or_else(failed)?;
        let below = path.strip_prefix(relative).map_err(|_| failed())?;
        if !holds(&record[&path], &state(&at.join(below))?) {
            return Ok(true);
        }
    }
    let mut pending = vec![PathBuf::new()];
    while let Some(directory) = pending.pop() {
        // An unrecorded path that existed at launch leaves no trace once the
        // host removes it, but its directory's listing changed.
        if host_listed(
            record,
            &relative.join(&directory),
            &at.join(&directory),
            since,
        ) {
            return Ok(true);
        }
        for entry in fs::read_dir(at.join(&directory)).map_err(|_| failed())? {
            let entry = entry.map_err(|_| failed())?;
            *budget = budget.checked_sub(1).ok_or_else(failed)?;
            let below = directory.join(entry.file_name());
            let path = relative.join(&below);
            let live = at.join(&below);
            let changed = match record.get(&path) {
                Some(recorded) => !holds(recorded, &state(&live)?),
                None => changed_since(&live, since),
            };
            if changed {
                return Ok(true);
            }
            if entry.file_type().map_err(|_| failed())?.is_dir() {
                pending.push(below);
            }
        }
    }
    Ok(false)
}

/// Separates a directory's state from the listing time a sync noted for it.
const STAMP: char = '~';

/// The state a record holds, without the marks a sync keeps beside it.
pub(super) fn base(recorded: &str) -> &str {
    let recorded = recorded.strip_suffix(OPEN).unwrap_or(recorded);
    recorded
        .split_once(STAMP)
        .map_or(recorded, |(base, _)| base)
}

fn stamp(recorded: &str) -> Option<i128> {
    let recorded = recorded.strip_suffix(OPEN).unwrap_or(recorded);
    recorded.split_once(STAMP)?.1.parse().ok()
}

/// When the directory at `at` last gained or lost a name, in nanoseconds
/// since the epoch. Renaming the directory itself leaves it alone.
fn listed(at: &Path) -> Option<i128> {
    at.symlink_metadata().ok().map(|metadata| {
        i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(metadata.mtime_nsec())
    })
}

/// Whether the host may have added or removed a name in the directory at
/// `relative`, now at `at`. A directory a sync wrote into compares with the
/// listing time it noted then; one a sync created is the sync's until it
/// writes into it; any other compares with the session's start.
pub(super) fn host_listed(record: &Record, relative: &Path, at: &Path, since: Option<u64>) -> bool {
    let recorded = record.get(relative).map(String::as_str);
    if let Some(stamp) = recorded.and_then(stamp) {
        return listed(at).is_none_or(|now| now != stamp);
    }
    let Some(since) = since else {
        return false;
    };
    let created =
        recorded.is_some_and(|recorded| base(recorded).starts_with(&format!("{DIRECTORY}@")));
    // An unrecorded parent a sync wrote into: its listing time is the sync's.
    let synced_into = record
        .range(relative.to_path_buf()..)
        .map(|(path, _)| path)
        .take_while(|path| path.starts_with(relative))
        .any(|path| path.parent() == Some(relative));
    !created && !synced_into && listed(at).is_some_and(|now| now >= i128::from(since))
}

/// Note the listing time of the recorded directory `parent` once a sync
/// wrote into it. `fresh` says the host had not changed the listing before
/// the write; one it had changed is noted with a time no listing has, so
/// replacing or removing the directory later still reads as a conflict.
pub(super) fn restamp(record: &mut Record, parent: &Path, workspace: &Path, fresh: bool) {
    if parent.as_os_str().is_empty() {
        return;
    }
    let now = if fresh {
        match listed(&workspace.join(parent)) {
            Some(now) => now,
            None => return,
        }
    } else {
        -1
    };
    let Some(recorded) = record.get_mut(parent) else {
        return;
    };
    let open = if recorded.ends_with(OPEN) { OPEN } else { "" };
    let state = base(recorded).to_owned();
    if state.starts_with(DIRECTORY) {
        *recorded = format!("{state}{STAMP}{now}{open}");
    }
}
