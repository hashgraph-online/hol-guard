//! The existing files a command would delete or write over, and the one move
//! that loses nothing: a file or folder given a free name in the workspace.
//!
//! The move is undone by moving it back, as long as nothing else in the
//! command can reach the new name. A second move, a deletion, a file written
//! by name or an extraction makes the moved work count as at risk again.

use super::paths::unquoted;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub(super) struct Losses {
    /// Existing files, each with the folder its name is read from.
    pub(super) files: Vec<(PathBuf, String)>,
    /// What a plain move takes away from its old name.
    moved: Vec<(PathBuf, String)>,
    moves: usize,
    /// Whether another part deletes or writes a file, there yet or not.
    pub(super) changes_more: bool,
}

impl Losses {
    pub(super) fn moves(&mut self, folders: &[PathBuf], source: &str) {
        self.moves += 1;
        self.moved.extend(
            folders
                .iter()
                .filter(|folder| folder.join(source).symlink_metadata().is_ok())
                .map(|folder| (folder.clone(), source.to_owned())),
        );
    }

    /// Every file at risk once the whole command is read.
    pub(super) fn at_risk(self, workspace: &Path) -> Vec<(PathBuf, String)> {
        let mut files = self.files;
        let free = self.moves == 1 && !self.changes_more;
        if !free
            || self
                .moved
                .iter()
                .any(|(folder, source)| holds_hooks(&folder.join(source), workspace))
        {
            files.extend(self.moved);
        }
        files
    }
}

/// Whether an existing file has a second name. What replaces its content
/// replaces it under the other name too, and that one may be anywhere.
#[cfg(unix)]
pub(super) fn has_another_name(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).is_ok_and(|found| found.is_file() && found.nlink() != 1)
}

/// Anything but one plain file with one name counts as having another here,
/// so a folder, a link and a file that cannot be asked keep the review.
#[cfg(windows)]
pub(super) fn has_another_name(path: &Path) -> bool {
    !guard_runtime_windows_process::is_single_link_file(path).unwrap_or(false)
}

#[cfg(not(any(unix, windows)))]
pub(super) fn has_another_name(_path: &Path) -> bool {
    // It cannot be told here, so the review stays.
    true
}

/// Whether `path` is spelled the way the disk stores it, from the workspace
/// down. Windows opens `KEPT.LOG` and a short name as `kept.log`, while Git
/// answers only for the name it is given: a tracked file would look ignored.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn spelled_as_stored(path: &Path, workspace: &Path) -> bool {
    let (Ok(real), Ok(root)) = (path.canonicalize(), workspace.canonicalize()) else {
        return false;
    };
    let stored = real.strip_prefix(root).ok();
    // `components` drops a `.` part, and a `..` part matches no stored name.
    stored.is_some_and(|stored| {
        path.strip_prefix(workspace)
            .is_ok_and(|given| given == stored)
    })
}

/// Whether `path` belongs to the checkout Git answers for in `folder`. A
/// project may ignore a folder that holds a checkout of its own: its Git then
/// calls a file ignored that the inner checkout tracks.
pub(super) fn in_the_same_checkout(path: &Path, folder: &Path) -> bool {
    let checkout = |folder: &Path| {
        let real = folder.canonicalize().ok()?;
        let found = real
            .ancestors()
            .find(|part| part.join(".git").symlink_metadata().is_ok());
        found.map(Path::to_path_buf)
    };
    path.parent()
        .and_then(checkout)
        .is_some_and(|found| Some(found) == checkout(folder))
}

/// Whether `path` is reached below the workspace through a link. What is
/// written there lands on the link's target, which its own name says nothing
/// about: an ignored link may lead to a tracked file.
pub(super) fn through_a_link(path: &Path, workspace: &Path) -> bool {
    let root = workspace.canonicalize().ok();
    for part in path.ancestors() {
        if part == workspace || root.as_deref() == Some(part) {
            return false;
        }
        if part
            .symlink_metadata()
            .is_ok_and(|found| found.is_symlink())
        {
            return true;
        }
        if root.is_some() && part.canonicalize().ok() == root {
            return false;
        }
    }
    false
}

/// Whether moving `source` would move the hooks Git runs for the workspace.
fn holds_hooks(source: &Path, workspace: &Path) -> bool {
    let Ok(source) = source.canonicalize() else {
        return true;
    };
    crate::pretool::post_merge_hook::hooks_folders(std::iter::once(&workspace.to_path_buf()))
        .iter()
        .any(|hooks| hooks.starts_with(&source) || source.starts_with(hooks))
}

/// The source of `mv` when it only gives one entry another plain name below
/// the folder it runs in. A hidden part may be Guard's, Git's or a tool's own
/// folder, and any other option may keep, link or replace something.
pub(super) fn renamed<'a>(name: &str, arguments: &[&'a str]) -> Option<&'a str> {
    if name != "mv" {
        return None;
    }
    let mut operands = Vec::new();
    let mut named = false;
    for word in arguments {
        match *word {
            "--" if !named => named = true,
            "-f" | "-i" | "-n" | "-v" if !named => {}
            word if plain(unquoted(word)) => operands.push(unquoted(word)),
            _ => return None,
        }
    }
    match operands.as_slice() {
        [source, _] => Some(source),
        _ => None,
    }
}

fn plain(path: &str) -> bool {
    let path = path.strip_prefix("./").unwrap_or(path);
    let path = path.trim_end_matches('/');
    !path.is_empty()
        && !path.starts_with('-')
        && path
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.'))
        && path
            .chars()
            .all(|letter| letter.is_alphanumeric() || "._-+@/".contains(letter))
}
