//! How one directory entry takes part in a glob expansion: whether a pattern
//! component matches its name, and whether the shell continues below it.
//!
//! A component with another word after it can only continue through a
//! directory, so `*/notes.md` never expands through a file called
//! `.DS_Store`, whatever `dotglob` says. Such an entry is skipped before its
//! name is matched. A hidden directory, or a link that could lead into one,
//! still refuses the expansion when the pattern could match it.

use super::{glob_matches, MAX_GLOB_ENTRIES, MAX_GLOB_MATCHES, MAX_WALK_DEPTH};
use std::path::{Path, PathBuf};

/// Whether the shell could continue a pattern below `path`: a real
/// directory, or a link, which may lead to one. A regular file or any other
/// entry ends the path there. An entry that cannot be inspected is kept, so
/// the usual screens judge it.
pub(super) fn descends_through(path: &Path) -> bool {
    std::fs::symlink_metadata(path).map_or(true, |metadata| {
        metadata.is_dir() || metadata.file_type().is_symlink()
    })
}

/// Whether one directory entry matches one pattern component. A hidden entry
/// matches only where the pattern itself leads with a literal `.` and the
/// caller has established that the match is printed by name. Folding case
/// matches ASCII names the way `nocaseglob` does and refuses (`None`) a hidden
/// entry the pattern could match under `dotglob` or a non-ASCII name, where
/// `?` means a byte or a character depending on the locale.
pub(super) fn component_matches(
    component: &str,
    name: &str,
    fold_case: bool,
    hidden: bool,
) -> Option<bool> {
    if !fold_case {
        return Some(
            (hidden || !name.starts_with('.'))
                && glob_matches(component.as_bytes(), name.as_bytes()),
        );
    }
    if !name.is_ascii() {
        return None;
    }
    let matched = glob_matches(
        component.to_ascii_lowercase().as_bytes(),
        name.to_ascii_lowercase().as_bytes(),
    );
    if matched && name.starts_with('.') && !hidden {
        return None;
    }
    Some(matched)
}

/// Whether the shell continues below this path: `Some(true)` for a real
/// directory, `Some(false)` for anything it skips, `None` for a link to a
/// directory, which a shell without `globstar` would follow.
pub(super) fn traversable(path: &Path) -> Option<bool> {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return Some(false);
    };
    if metadata.file_type().is_symlink() {
        return std::fs::metadata(path)
            .map_or(Some(false), |target| (!target.is_dir()).then_some(false));
    }
    Some(metadata.is_dir())
}

/// `directory` and every non-hidden real directory below it.
pub(super) fn nested_directories(
    directory: &Path,
    found: &mut Vec<PathBuf>,
    inspected: &mut usize,
    capped: &mut bool,
) -> Option<()> {
    let mut pending = vec![(directory.to_path_buf(), 0_usize)];
    while let Some((path, depth)) = pending.pop() {
        if depth > MAX_WALK_DEPTH {
            return None;
        }
        if found.len() >= MAX_GLOB_MATCHES {
            *capped = true;
            return None;
        }
        for entry in std::fs::read_dir(&path).ok()? {
            *inspected += 1;
            if *inspected > MAX_GLOB_ENTRIES {
                *capped = true;
                return None;
            }
            let entry = entry.ok()?;
            let name = entry.file_name();
            if name.to_str()?.starts_with('.') {
                continue;
            }
            let child = entry.path();
            if traversable(&child)? {
                pending.push((child, depth + 1));
            }
        }
        found.push(path);
    }
    Some(())
}
