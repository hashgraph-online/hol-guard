//! Git folders that are not named `.git`: one a `.git` pointer file or link
//! leads to, or a bare repository. The box protects their configuration,
//! hooks and other Git metadata as it does those under `.git`.

use super::credentials::seatbelt_string;
use super::profiles::workspace_profile::{self, bounded, ci};
use crate::host_trigger_catalog;
use crate::restricted_command::RestrictedPytestError;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// More than this and the box is refused: each takes its own profile rules.
const MAX_GIT_FOLDERS: usize = 256;

/// How many entries, folders included, the walk of one root listed.
#[derive(Clone, Copy, Default)]
pub(super) struct Counts {
    pub(super) all: usize,
    /// Those inside the root's own `.git` folder.
    pub(super) in_git: usize,
}

/// What the launch walk found.
#[derive(Default)]
pub(super) struct Found {
    /// Repositories below the workspace's own folder.
    pub(super) nested: BTreeSet<PathBuf>,
    /// Folders not named `.git` that Git would use as one.
    pub(super) git_folders: BTreeSet<PathBuf>,
    /// Folders whose `.git` is a pointer file or a link.
    pub(super) pointer_holders: BTreeSet<PathBuf>,
    /// How many entries each root holds, by its resolved path.
    pub(super) counts: BTreeMap<PathBuf, Counts>,
}

impl Found {
    /// Record one file or link the walk visited, `relative` to its root.
    pub(super) fn visit(&mut self, path: &Path, relative: &str) {
        let (parent, name) = relative.rsplit_once('/').unwrap_or(("", relative));
        let Some(directory) = path.parent() else {
            return;
        };
        if parent.split('/').any(is_dot_git) {
            return;
        }
        // The walk visits no directory, so a `.git` here is a pointer.
        if is_dot_git(name) {
            self.pointer_holders.insert(directory.to_path_buf());
        } else if name.eq_ignore_ascii_case("HEAD") && marks_git_folder(path) {
            self.git_folders.insert(directory.to_path_buf());
        }
    }
}

fn is_dot_git(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git")
}

/// Whether the `HEAD` at `head` makes its folder one Git would take.
pub fn is_git_folder_head(head: &Path) -> bool {
    marks_git_folder(head)
}

/// Whether Git would take `head` for a repository's `HEAD`. A remote's
/// `HEAD`, which points under `refs/remotes`, and a reflog, which is longer
/// than one object name, are neither, unless Git's `objects` is beside them:
/// Git itself takes both. A file that cannot be read counts.
fn marks_git_folder(head: &Path) -> bool {
    let beside_objects = || {
        head.parent()
            .is_some_and(|folder| folder.join("objects").symlink_metadata().is_ok())
    };
    let own = |target: &str| {
        target.starts_with("refs/") && (!target.starts_with("refs/remotes/") || beside_objects())
    };
    let metadata = match head.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
    };
    if metadata.file_type().is_symlink() {
        return std::fs::read_link(head).is_ok_and(|target| target.to_str().is_some_and(own));
    }
    if !metadata.is_file() {
        return false;
    }
    let mut start = Vec::new();
    let read = std::fs::File::open(head).and_then(|file| file.take(256).read_to_end(&mut start));
    if read.is_err() {
        return true;
    }
    let text = String::from_utf8_lossy(&start);
    let text = text.trim_end();
    match text.strip_prefix("ref:") {
        Some(target) => own(target.trim_start()),
        None => {
            let digits = text.bytes().take_while(u8::is_ascii_hexdigit).count();
            (matches!(text.len(), 40 | 64) && digits == text.len())
                || (digits >= 40 && beside_objects())
        }
    }
}

/// The catalog's names inside a Git folder that Git executes or obeys.
pub(super) fn entries() -> Result<Vec<&'static str>, RestrictedPytestError> {
    host_trigger_catalog::git_directory_entries()
        .filter(|entries| !entries.is_empty())
        .ok_or_else(workspace_profile::invalid)
}

/// Whether `path` is one of `entries`, or inside one, in a Git folder at or
/// below `root` that is not under a `.git`.
pub(super) fn protects(root: &Path, path: &Path, entries: &[&str]) -> bool {
    path.ancestors()
        .skip(1)
        .take_while(|folder| folder.starts_with(root))
        .any(|folder| {
            let (Ok(inside), Ok(outside)) = (path.strip_prefix(folder), folder.strip_prefix(root))
            else {
                return false;
            };
            // Folded on every disk, which only ever refuses more.
            let inside = inside.to_string_lossy().to_ascii_lowercase();
            entries.iter().any(|entry| {
                inside
                    .strip_prefix(entry)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            }) && !outside.components().any(|part| {
                matches!(part, Component::Normal(name) if name.to_str().is_some_and(is_dot_git))
            }) && marks_git_folder(&folder.join("HEAD"))
        })
}

/// Whether `path` is inside Git's own data below `root`, where the box lets
/// no command add a link.
pub(super) fn inside_git_data(root: &Path, path: &Path) -> bool {
    path.ancestors()
        .skip(1)
        .take_while(|folder| folder.starts_with(root))
        .any(|folder| {
            folder
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(is_dot_git)
                || marks_git_folder(&folder.join("HEAD"))
        })
}

/// Seatbelt rules refusing to create a link, or move one, into any `.git`
/// below `repositories` or into a folder in `git_folders`. These rules do not
/// cover every way a link can arrive.
pub(super) fn link_denials<'a>(
    repositories: &[&Path],
    git_folders: impl IntoIterator<Item = &'a Path>,
) -> Result<Vec<String>, RestrictedPytestError> {
    let mut patterns = Vec::new();
    for root in repositories {
        patterns.push(format!(
            "^{}/(.*/)?{}/",
            ci(&root.to_string_lossy())?,
            ci(".git")?
        ));
    }
    for folder in git_folders {
        patterns.push(format!("^{}/", ci(&folder.to_string_lossy())?));
    }
    Ok(patterns
        .iter()
        .map(|pattern| {
            format!(
                "(deny file-write-create (require-all (vnode-type SYMLINK) (regex {})))",
                seatbelt_string(pattern)
            )
        })
        .collect())
}

/// Seatbelt write denials for what the walk found: each Git folder's entries,
/// and renaming that folder, a pointer's folder, or a folder above either,
/// since Seatbelt checks only the path an operation names.
pub(super) fn denial_patterns(
    roots: &[&Path],
    found: &Found,
) -> Result<Vec<String>, RestrictedPytestError> {
    if found.git_folders.len() + found.pointer_holders.len() > MAX_GIT_FOLDERS {
        return Err(RestrictedPytestError::new(
            workspace_profile::links::LINK_CHECK_BUDGET_REASON_CODE,
            "HOL Guard did not run this command in its workspace sandbox: the workspace holds \
             too many Git folders to protect.",
        ));
    }
    let entries = entries()?;
    let mut patterns = Vec::new();
    for folder in &found.git_folders {
        let prefix = format!("^{}/", ci(&folder.to_string_lossy())?);
        patterns.extend(bounded(&prefix, &entries, "(/.*)?$")?);
    }
    let mut fixed = BTreeSet::new();
    for directory in found.git_folders.iter().chain(&found.pointer_holders) {
        fixed.extend(directory.ancestors().take_while(|directory| {
            roots
                .iter()
                .any(|root| directory.starts_with(root) && directory != root)
        }));
    }
    for directory in fixed {
        patterns.push(format!("^{}$", ci(&directory.to_string_lossy())?));
    }
    Ok(patterns)
}

#[cfg(all(test, unix))]
#[path = "git_folders_tests.rs"]
mod tests;
