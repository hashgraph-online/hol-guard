//! How many links a linked home skill folder's spelling passes through.
//!
//! The owner checks in [`super`] walk the folders from a tool's home down to
//! the link and from the home folder down to where the link resolves. A
//! second link on the way would sit in a folder neither walk covers, so
//! whoever may change that folder could point it somewhere else after the
//! check. Only one direct link is followed. The link's own target is walked
//! as spelled, including a directory that `..` later leaves, so a folder
//! another account can change cannot sit on that route. A directory the
//! absolute target enters outside home, and then leaves with `..`, must be
//! one only the home owner can change. A prefix of home itself stays
//! unchecked, so a system ancestor does not have to belong to that owner.

use std::path::{Component, Path, PathBuf};

/// The spelling passes through exactly one link, and that link names its
/// target with no further link on the way.
pub(super) fn one_direct_link(base: &Path, parts: &[&str], homes: [&Path; 2]) -> bool {
    let mut folder = base.to_path_buf();
    let mut links = 0;
    for part in parts {
        folder.push(part);
        let Ok(entry) = std::fs::symlink_metadata(&folder) else {
            return false;
        };
        if !entry.file_type().is_symlink() {
            continue;
        }
        links += 1;
        let (Ok(target), Some(parent)) = (std::fs::read_link(&folder), folder.parent()) else {
            return false;
        };
        // No link stands above this one, so `..` in a relative target, the
        // form skill installers write, names the folder it spells.
        let Some(resolved) = spelled_target(parent, &target, homes) else {
            return false;
        };
        if links > 1 || !unlinked_below_home(&resolved, homes) {
            return false;
        }
    }
    links == 1
}

/// Walk the link target as the shell will, and refuse a directory on that
/// route that someone other than the home owner can change. `..` is checked
/// before it is folded away, so a writable folder the route enters and then
/// leaves still fails.
fn spelled_target(parent: &Path, target: &Path, homes: [&Path; 2]) -> Option<PathBuf> {
    let mut current = if target.is_absolute() {
        PathBuf::new()
    } else {
        parent.to_path_buf()
    };
    for component in target.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                current.push(component);
                if !off_home_route_step(&current, homes) {
                    return None;
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                // A `..` above home leaves either a prefix of home or a
                // directory only the owner can change. Once the route is
                // inside home, the folder it leaves must be owner-only, and
                // the step must stay in home.
                if at_or_below_home(&current, homes) {
                    if below_home(&current, homes) && !owner_only_step(&current, homes) {
                        return None;
                    }
                    if !current.pop() || !at_or_below_home(&current, homes) {
                        return None;
                    }
                } else if !off_home_route_step(&current, homes) || !current.pop() {
                    return None;
                }
            }
            Component::Normal(name) => {
                current.push(name);
                // A directory off the home route can be replaced before the
                // shell walks it, and a symlink there can make a later `..`
                // leave the path this walk returns. A prefix of the home
                // spelling itself may be a symlink, as `/var` is on macOS.
                if !off_home_route_step(&current, homes) {
                    return None;
                }
                if below_home(&current, homes) {
                    let entry = std::fs::symlink_metadata(&current).ok()?;
                    if entry.file_type().is_symlink() {
                        return None;
                    }
                    if entry.is_dir() && !owner_only_step(&current, homes) {
                        return None;
                    }
                }
            }
        }
    }
    at_or_below_home(&current, homes).then_some(current)
}

fn owner_only_step(folder: &Path, homes: [&Path; 2]) -> bool {
    homes
        .iter()
        .any(|home| super::owner_only_folder(folder, home))
}

fn below_home(path: &Path, homes: [&Path; 2]) -> bool {
    homes
        .iter()
        .any(|home| path.starts_with(home) && path != *home)
}

fn at_or_below_home(path: &Path, homes: [&Path; 2]) -> bool {
    homes.iter().any(|home| path.starts_with(home))
}

/// Whether an absolute step may stand on `path`. Home, the folders below it,
/// and a prefix of either home spelling are left to the checks around this
/// walk. Any other directory must be one only the home owner can change, and
/// it must not be a symlink.
fn off_home_route_step(path: &Path, homes: [&Path; 2]) -> bool {
    if path.as_os_str().is_empty()
        || at_or_below_home(path, homes)
        || homes.iter().any(|home| home.starts_with(path))
    {
        return true;
    }
    let Ok(entry) = std::fs::symlink_metadata(path) else {
        return false;
    };
    entry.is_dir() && !entry.file_type().is_symlink() && owner_only_step(path, homes)
}

/// A path inside the home folder, spelled from either name of it, that
/// passes through no link below the home folder.
fn unlinked_below_home(path: &Path, homes: [&Path; 2]) -> bool {
    homes.into_iter().any(|home| {
        let Ok(relative) = path.strip_prefix(home) else {
            return false;
        };
        let mut folder = home.to_path_buf();
        relative.components().all(|component| {
            folder.push(component);
            std::fs::symlink_metadata(&folder).is_ok_and(|entry| !entry.file_type().is_symlink())
        })
    })
}
