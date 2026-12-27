//! A content search inside an agent's own notes folder.
//!
//! `~/.codex/plans`, `~/.codex/memories`, `~/.claude/plans` and
//! `~/.grok/memory-v2` are hidden by their own path, so the bounded read
//! refuses them as a search root, though a direct read of each note below
//! them is admitted. The search is admitted the same way: every file it opens
//! must be a note its own direct read allows. A database, a log or a login
//! file among the notes keeps the review, unless the search's globs leave it
//! out.

use crate::pretool::read_paths::{allowances::codex_notes_document, AGENT_NOTE_ROOTS};
use crate::pretool::search_scope_filter::{Override, SearchFilter};
use crate::runtime_read_paths::canonicalize_text;
use std::path::{Component, Path};

/// Entries one search may reach before it keeps the review.
const MAX_NOTE_ENTRIES: usize = 2048;

/// True when `target` is a folder of agent notes and a search of it opens
/// nothing but notes. `filter` narrows the files the search opens; `None`
/// opens every one, and so does a filter matched against a path, whose base
/// this walk does not model. Links are never followed and always refuse.
pub(in crate::pretool) fn note_tree_proven(
    target: &str,
    filter: Option<&SearchFilter>,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let typed = Path::new(target);
    if !crate::pretool::safe_reads::verified_path_context(home_dir, cwd)
        || target.contains('$')
        || target.split(['/', '\\']).any(|part| part == "..")
    {
        return false;
    }
    let typed = match (target.strip_prefix("~/"), typed.is_absolute(), cwd) {
        (Some(below), _, _) => match home_dir {
            // Bash keeps every slash after `~/`, so `~//notes` is `$HOME/notes`.
            // An absolute remainder would replace `home` in `Path::join` and
            // the proof would inspect a different directory than the shell reads.
            Some(home) => {
                let below = Path::new(below.trim_start_matches('/'));
                // On Windows a drive or a leading `\` replaces `home` too.
                if below.has_root()
                    || below
                        .components()
                        .any(|part| matches!(part, Component::Prefix(_)))
                {
                    return false;
                }
                Path::new(home).join(below)
            }
            None => return false,
        },
        (None, true, _) => typed.to_path_buf(),
        (None, false, Some(cwd)) => Path::new(cwd).join(typed),
        (None, false, None) => return false,
    };
    // The path as written, not the folder it resolves to. A link aimed at a
    // notes folder would otherwise be searched as that folder.
    if guard_secure_fs::contains_symlink_component(&typed) {
        return false;
    }
    let Ok(root) = canonicalize_text(&typed) else {
        return false;
    };
    let filter = filter.filter(|filter| !filter.is_path_shaped());
    if !root.is_dir() || !note_directory(&root, home_dir) {
        return false;
    }
    // Every reading of one submission asks the same tree again.
    let key = format!("note-tree\0{root:?}\0{filter:?}\0{home_dir:?}");
    crate::pretool::search::memoized_keyed(key, || opens_only_notes(&root, filter, home_dir))
}

/// [`note_tree_proven`] for a shell `rg` root. `globs` are the inclusions that
/// narrow the search, empty when none can. The shell expands `~` from its own
/// `HOME`, so that spelling counts only when the two homes are one.
pub(in crate::pretool) fn rg_note_tree_proven(
    root: &str,
    globs: &[&str],
    context: crate::pretool::PathContext<'_>,
) -> bool {
    let filter = (!globs.is_empty())
        .then(|| SearchFilter::from_rg_inclusions(globs))
        .flatten();
    (!root.starts_with('~') || context.shell_home_matches)
        && note_tree_proven(root, filter.as_ref(), context.home_dir, context.cwd)
}

/// A root of a globbed `rg` that the bounded read does not admit as a folder:
/// agent notes, or a regular file, which was screened as a path already.
pub(in crate::pretool) fn rg_unverified_root_proven(
    target: &str,
    filter: &SearchFilter,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    note_tree_proven(target, Some(filter), home_dir, cwd)
        || cwd.is_some_and(|cwd| {
            std::fs::symlink_metadata(Path::new(cwd).join(target))
                .is_ok_and(|metadata| metadata.is_file())
        })
}

/// A notes folder, or a visible folder below one, with no link on the way.
fn note_directory(root: &Path, home_dir: Option<&str>) -> bool {
    let Some(home) = home_dir.and_then(|home| canonicalize_text(Path::new(home)).ok()) else {
        return false;
    };
    AGENT_NOTE_ROOTS.iter().any(|name| {
        let notes = name
            .split('/')
            .fold(home.clone(), |path, part| path.join(part));
        canonicalize_text(&notes).is_ok_and(|resolved| resolved == notes)
            && root.strip_prefix(&notes).is_ok_and(|relative| {
                relative.components().all(|component| {
                    matches!(component, Component::Normal(part)
                        if !part.to_string_lossy().starts_with('.'))
                }) && !guard_secure_fs::credential_directory_path(relative)
            })
    })
}

fn opens_only_notes(root: &Path, filter: Option<&SearchFilter>, home_dir: Option<&str>) -> bool {
    let mut pending = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            return false;
        };
        for entry in entries {
            seen += 1;
            let Ok(entry) = entry else {
                return false;
            };
            // `file_type` reads the entry itself, so a link is seen as one.
            let Ok(kind) = entry.file_type() else {
                return false;
            };
            if seen > MAX_NOTE_ENTRIES || kind.is_symlink() {
                return false;
            }
            if kind.is_dir() {
                pending.push(entry.path());
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return false;
            };
            // A filter that only leaves names out answers `Undecided` for the
            // files it still opens, so only a skipped one is passed over.
            let opened = filter
                .is_none_or(|filter| filter.override_for(name, name, false) != Override::Skipped);
            if opened && !(kind.is_file() && note_readable(&entry.path(), home_dir)) {
                return false;
            }
        }
    }
    true
}

fn note_readable(path: &Path, home_dir: Option<&str>) -> bool {
    guard_secure_fs::sensitive_path_family(path).is_none()
        && !guard_secure_fs::credential_named_path(path)
        && codex_notes_document(path, home_dir)
}

#[cfg(test)]
#[path = "search_scope_notes_tests.rs"]
mod tests;
