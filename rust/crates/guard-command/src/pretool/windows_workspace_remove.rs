//! The `rm [-r] [-f] <path> ...` step of a Windows workspace command list.
//!
//! The sink removes each entry inside the workspace root. The root itself,
//! Git's own directory in any spelling Windows accepts for it, anything
//! inside one, a link or reparse point, and a directory tree that holds any
//! of these are not read, so the list keeps its review.
use super::{plain, python_resolved, within};
use crate::pretool::sink_peel::{operator, Token};
use crate::pretool::workspace_contained::entry::budget;
use std::path::{Component, Path, PathBuf};

/// The most entries one `rm` step may name.
const MAX_REMOVALS: usize = 16;

/// The most entries a recursive removal may reach before it is refused.
const MAX_TREE_ENTRIES: usize = 4096;

/// The entries `rm [-r|-R] [-f] <path> ...` removes, and its two switches.
///
/// Each operand is a plain relative word (quotes around one change
/// nothing) whose parent resolves inside `root`.
pub(super) fn remove(
    tokens: &[Token],
    current: &Path,
    root: &Path,
) -> Option<(Vec<PathBuf>, bool, bool)> {
    let (mut recursive, mut force) = (false, false);
    let mut paths = Vec::new();
    for token in &tokens[1..] {
        if operator(token).is_some() || token.1 {
            return None;
        }
        let text = token.0.as_str();
        if let Some(flags) = text.strip_prefix('-') {
            if !paths.is_empty() || flags.is_empty() {
                return None;
            }
            for flag in flags.chars() {
                match flag {
                    'r' | 'R' => recursive = true,
                    'f' => force = true,
                    _ => return None,
                }
            }
            continue;
        }
        if !plain(text) || paths.len() == MAX_REMOVALS {
            return None;
        }
        paths.push(removable(text, current, root, recursive)?);
    }
    (!paths.is_empty()).then_some((paths, recursive, force))
}

/// Whether Windows would open `name` as Git's own directory: it drops
/// trailing dots and spaces from a name and compares without case.
pub(super) fn git_name(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_none_or(|name| {
        name.trim_end_matches(['.', ' '])
            .eq_ignore_ascii_case(".git")
    })
}

/// The entry one `rm` operand names, when it may be removed (see [`remove`]).
pub(super) fn removable(
    operand: &str,
    current: &Path,
    root: &Path,
    recursive: bool,
) -> Option<PathBuf> {
    // A drive prefix (`C:x`) names a directory other than the current one,
    // and a separator or `.` at the end (`dir/.`, `file\`) names something
    // other than the last word, so neither is read.
    if Path::new(operand).is_absolute()
        || operand.contains(':')
        || operand
            .split(['/', '\\'])
            .any(|segment| segment.is_empty() || segment == ".")
    {
        return None;
    }
    let spelled = Path::new(operand);
    let mut parts = spelled.components();
    let Some(Component::Normal(name)) = parts.next_back() else {
        return None;
    };
    let parent = std::fs::canonicalize(current.join(parts.as_path())).ok()?;
    let entry = parent.join(name);
    // Some systems resolve `file/` to the file, which holds no entry.
    if !parent.is_dir() || !within(&parent, root) || entry == root {
        return None;
    }
    let inside = entry.strip_prefix(root).ok()?;
    if inside.components().any(|part| git_name(part.as_os_str())) {
        return None;
    }
    if let Ok(found) = std::fs::symlink_metadata(&entry) {
        if linked(&found) || (found.is_dir() && !recursive) {
            return None;
        }
        // The name as stored, so a short name (`GIT~1`) for Git's directory
        // is caught too.
        let stored = std::fs::canonicalize(&entry).ok()?;
        if stored
            .strip_prefix(std::fs::canonicalize(root).ok()?)
            .ok()?
            .components()
            .any(|part| git_name(part.as_os_str()))
        {
            return None;
        }
        if found.is_dir() && !plain_tree(&entry) {
            return None;
        }
    }
    Some(python_resolved(&entry, entry.clone()))
}

/// Whether the entry is a symbolic link or a reparse point.
pub(super) fn linked(found: &std::fs::Metadata) -> bool {
    if found.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        if found.file_attributes() & REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Whether a directory tree holds no Git directory (a nested repository's
/// history) and no link or reparse point, within a bounded walk that ends with
/// the time the hook's screens have.
fn plain_tree(directory: &Path) -> bool {
    let mut pending = vec![directory.to_path_buf()];
    let mut seen = 0usize;
    while let Some(next) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&next) else {
            return false;
        };
        for entry in entries {
            seen += 1;
            let Ok(entry) = entry else {
                return false;
            };
            let Ok(found) = std::fs::symlink_metadata(entry.path()) else {
                return false;
            };
            if seen > MAX_TREE_ENTRIES
                || budget::spent()
                || git_name(&entry.file_name())
                || linked(&found)
            {
                return false;
            }
            if found.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    true
}
