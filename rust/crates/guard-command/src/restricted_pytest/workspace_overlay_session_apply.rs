//! A session sync's guarded apply: one change, applied only while the live
//! path still holds what the sync compared.

use super::*;

/// Apply `change` only while the live path still holds `live`, the state
/// the sync just compared. The live entry is first moved aside, then compared
/// again: a host edit made since the comparison puts it back and reads as a
/// conflict (`Ok(false)`), so the edit is never replaced. The entry moved
/// aside is removed once the change is in place, and put back if it fails;
/// one that cannot be removed is named in `leftover`. An applied file or
/// symlink carries the state it installed.
pub(super) fn apply_guarded(
    change: &Change,
    upper: &Path,
    workspace: &Path,
    live: &str,
    record: &Record,
    since: Option<u64>,
    leftover: &mut Vec<PathBuf>,
) -> Result<Option<Option<String>>, RestrictedPytestError> {
    if change.kind == Kind::Directory {
        return apply_change(change, upper, workspace).map(Some);
    }
    let target = workspace.join(&change.relative);
    let aside = if live == ABSENT {
        None
    } else {
        let aside = stage(&target, |aside| {
            match aside.symlink_metadata() {
                Ok(_) => return Err(std::io::ErrorKind::AlreadyExists.into()),
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
                Err(_) => {}
            }
            fs::rename(&target, aside)
        })?;
        // Every step after the move puts the entry back when it fails.
        match state(&aside) {
            Ok(held) if holds(live, &held) => {}
            Ok(_) => return restore(&aside, &target, workspace, leftover).map(|()| None),
            Err(error) => return restore(&aside, &target, workspace, leftover).and(Err(error)),
        }
        // A directory reads the same whatever it holds, so what is below it
        // is compared again once nothing can change it in place.
        if live == DIRECTORY {
            let mut budget = MAX_ENTRIES;
            match host_changed_below(record, &change.relative, &aside, since, &mut budget) {
                Ok(false) => {}
                Ok(true) => return restore(&aside, &target, workspace, leftover).map(|()| None),
                Err(error) => return restore(&aside, &target, workspace, leftover).and(Err(error)),
            }
        }
        Some(aside)
    };
    match state(&target) {
        Ok(now) if now == ABSENT => {}
        Ok(_) => {
            // The host made the path while the live entry was aside.
            if let Some(aside) = &aside {
                discard(aside, workspace, leftover);
            }
            return Ok(None);
        }
        Err(error) => {
            if let Some(aside) = &aside {
                restore(aside, &target, workspace, leftover)?;
            }
            return Err(error);
        }
    }
    // Installed only onto the free name: an entry the host made there
    // since the check stays, and the change fails without touching it.
    match apply_change_to(change, upper, workspace, true) {
        Ok(installed) => {
            if let Some(aside) = &aside {
                discard(aside, workspace, leftover);
            }
            // A removal installs nothing at the name, so a host entry made
            // there after the check above is a conflict, not the removal
            // applied; the host's entry stays.
            if change.kind == Kind::Whiteout && !matches!(state(&target), Ok(now) if now == ABSENT)
            {
                return Ok(None);
            }
            Ok(Some(installed))
        }
        Err(error) => {
            if let Some(aside) = &aside {
                restore(aside, &target, workspace, leftover)?;
            }
            Err(error)
        }
    }
}

/// Put an entry moved aside back at `target`, never over something the host
/// made there meanwhile. An entry that cannot go back is reported, so the
/// path reads as failed rather than silently missing, and its staged name
/// is named in `leftover` so the user can find it.
fn restore(
    aside: &Path,
    target: &Path,
    workspace: &Path,
    leftover: &mut Vec<PathBuf>,
) -> Result<(), RestrictedPytestError> {
    rename_new(aside, target).map_err(|_| {
        leftover.push(aside.strip_prefix(workspace).unwrap_or(aside).to_path_buf());
        failed()
    })
}

/// Remove an entry moved aside. A directory the envelope's change replaced
/// may hold read-only directories, which are opened to their owner first.
/// What still cannot go is named, relative to the workspace, in `leftover`.
fn discard(aside: &Path, workspace: &Path, leftover: &mut Vec<PathBuf>) {
    if remove(aside).is_ok() {
        return;
    }
    let mut budget = MAX_ENTRIES;
    let mut pending = vec![aside.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(metadata) = directory.symlink_metadata() else {
            continue;
        };
        if !metadata.is_dir() || budget == 0 {
            continue;
        }
        budget -= 1;
        let _ = fs::set_permissions(
            &directory,
            fs::Permissions::from_mode(metadata.mode() & 0o7777 | 0o700),
        );
        if let Ok(entries) = fs::read_dir(&directory) {
            pending.extend(entries.filter_map(Result::ok).map(|entry| entry.path()));
        }
    }
    if remove(aside).is_err() {
        leftover.push(aside.strip_prefix(workspace).unwrap_or(aside).to_path_buf());
    }
}
