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
    let recorded = open_mark(recorded).0;
    recorded
        .split_once(STAMP)
        .map_or(recorded, |(base, _)| base)
}

fn stamp(recorded: &str) -> Option<i128> {
    let recorded = open_mark(recorded).0;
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
/// listing time it noted then, the workspace root included; one a sync
/// created is the sync's until it writes into it; any other compares with
/// the session's start.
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
    !created && listed(at).is_some_and(|now| now >= i128::from(since))
}

/// The names in the directory at `at`, or `None` when it cannot be read.
pub(super) fn listing(at: &Path) -> Option<BTreeSet<std::ffi::OsString>> {
    let mut budget = MAX_ENTRIES;
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(at).ok()? {
        budget = budget.checked_sub(1)?;
        names.insert(entry.ok()?.file_name());
    }
    Some(names)
}

/// Note the listing time of the parent of `relative` once a sync wrote
/// `relative` into it. `fresh` says the host had not changed the listing
/// before the write, and `before` holds its names then. The listing is
/// trusted only when it differs from `before` by the one name the sync
/// wrote; otherwise the host changed it meanwhile, and it is noted with a
/// time no listing has, so replacing or removing the directory later, or
/// making a name the host removed, still reads as a conflict. The workspace
/// root, which nothing records, is noted under the empty path.
pub(super) fn restamp(
    record: &mut Record,
    relative: &Path,
    workspace: &Path,
    fresh: bool,
    before: Option<&BTreeSet<std::ffi::OsString>>,
) {
    let parent = relative.parent().unwrap_or(Path::new(""));
    let at = workspace.join(parent);
    let now = listed(&at);
    let only_this = || {
        let (Some(before), Some(after), Some(name)) = (before, listing(&at), relative.file_name())
        else {
            return false;
        };
        let mut expected = before.clone();
        expected.remove(name);
        let mut seen = after;
        seen.remove(name);
        expected == seen
    };
    let now = match now {
        Some(now) if fresh && only_this() => now,
        _ => -1,
    };
    if parent.as_os_str().is_empty() {
        record.insert(PathBuf::new(), format!("{DIRECTORY}{STAMP}{now}"));
        return;
    }
    let Some(recorded) = record.get_mut(parent) else {
        return;
    };
    let (rest, installed) = open_mark(recorded);
    let open = installed.map_or_else(String::new, |installed| format!("{OPEN}={installed}"));
    let state = base(rest).to_owned();
    if state.starts_with(DIRECTORY) {
        *recorded = format!("{state}{STAMP}{now}{open}");
    }
}
