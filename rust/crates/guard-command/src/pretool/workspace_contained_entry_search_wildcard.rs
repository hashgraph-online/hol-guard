//! The one folder a wildcard operand such as `ci/checks/*.py` selects from.

use std::path::{Path, PathBuf};

/// The folder inside `cwd` that holds every name `operand` can expand to, or
/// `None` when that is not certain and the whole project is searched instead.
///
/// Only the last part may hold a wildcard, made of plain name characters and
/// `*`, `?` or `[...]`. A part that starts with a dot could select `..`, and
/// zsh reads `(`, `^`, `#` and `~` in a part as operators. A recursive search
/// follows a link it is handed by name, so a folder that holds any link is
/// not enough either.
pub(super) fn wildcard_folder(operand: &str, cwd: &Path) -> Option<PathBuf> {
    let (folder, name) = operand.rsplit_once('/')?;
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
    if folder.is_empty()
        || !folder.bytes().all(|byte| plain(byte) || byte == b'/')
        || name.starts_with('.')
        || !name.contains(['*', '?', '['])
        || !name
            .bytes()
            .all(|byte| plain(byte) || b"*?[]".contains(&byte))
    {
        return None;
    }
    let folder = cwd.join(folder).canonicalize().ok()?;
    if !folder.starts_with(cwd) {
        return None;
    }
    for entry in std::fs::read_dir(&folder).ok()? {
        if entry.ok()?.file_type().ok()?.is_symlink() {
            return None;
        }
    }
    Some(folder)
}

/// Whether a search with a wildcard may print a credential under another name.
///
/// The folder above is the one a wildcard names now. An earlier step may take
/// the match away, which leaves the search the whole project, so the review's
/// own reading of the command is asked as well.
pub(super) fn prints_linked_credential(
    model: &crate::CanonicalCommandV1,
    cwd: &Path,
    home: Option<&str>,
) -> bool {
    let context = crate::pretool::PathContext {
        home_dir: home,
        cwd: cwd.to_str(),
        ..Default::default()
    };
    model.segments.iter().any(|segment| {
        let name = segment.executable.as_deref();
        matches!(
            name.map(crate::pretool::executable_basename),
            Some("rg" | "grep" | "egrep" | "fgrep")
        ) && segment
            .arguments
            .iter()
            .any(|argument| argument.contains(['*', '?', '[', '{']))
            && crate::pretool::search::prints_linked_credential(model, segment, context)
    })
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_entry_search_wildcard_tests.rs"]
mod tests;
