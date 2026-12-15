//! How many links a linked home skill folder's spelling passes through.
//!
//! The owner checks in [`super`] walk the folders from a tool's home down to
//! the link and from the home folder down to where the link resolves. A
//! second link on the way would sit in a folder neither walk covers, so
//! whoever may change that folder could point it somewhere else after the
//! check. Only one direct link is followed.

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
        let mut resolved = PathBuf::new();
        for component in parent.join(target).components() {
            match component {
                Component::ParentDir => {
                    resolved.pop();
                }
                Component::CurDir => {}
                other => resolved.push(other),
            }
        }
        if links > 1 || !unlinked_below_home(&resolved, homes) {
            return false;
        }
    }
    links == 1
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
