//! Finding the record that holds an absolute path.
//!
//! Records hold paths relative to the root they were taken in. A person
//! names a path as they see it, perhaps after it was deleted, so the path is
//! compared both as given and with its nearest existing ancestor resolved.

use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use crate::at;
use crate::record::{decode, encode};
use crate::restore::Selection;
use crate::store::Journal;
use crate::Result;

/// The selection that restores `path`, an absolute path, as it was before
/// the last recorded change to it, or `None` when no record holds it.
pub fn path_selection(journal: &Journal, path: &Path) -> Result<Option<Selection>> {
    let forms = forms(path);
    let mut newest: Option<(String, PathBuf, Vec<u8>)> = None;
    for session in journal.sessions()? {
        for record in session.calls {
            let Some(root) = decode(&record.root).map(|bytes| PathBuf::from(at::name(&bytes)))
            else {
                continue;
            };
            for form in &forms {
                let Ok(relative) = form.strip_prefix(&root) else {
                    continue;
                };
                let relative = relative.as_os_str().as_bytes().to_vec();
                let wanted = encode(&relative);
                let holds =
                    !relative.is_empty() && record.entries.iter().any(|kept| kept.path == wanted);
                let newer = newest.as_ref().is_none_or(|(call, ..)| record.call > *call);
                if holds && newer {
                    newest = Some((record.call.clone(), root.clone(), relative));
                }
            }
        }
    }
    Ok(newest.map(|(_, root, path)| Selection::Path { root, path }))
}

/// `path` with `.` and `..` folded away, and again with its nearest existing
/// ancestor resolved, without repeats. A relative path has no form.
fn forms(path: &Path) -> Vec<PathBuf> {
    if !path.is_absolute() {
        return Vec::new();
    }
    let mut folded = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                folded.pop();
            }
            Component::CurDir => {}
            other => folded.push(other),
        }
    }
    let mut forms = vec![folded.clone()];
    let mut ancestor = folded.as_path();
    let mut rest = Vec::new();
    while let Some(parent) = ancestor.parent() {
        if let Ok(resolved) = ancestor.canonicalize() {
            let mut resolved = resolved;
            for name in rest.iter().rev() {
                resolved.push(name);
            }
            if resolved != folded {
                forms.push(resolved);
            }
            break;
        }
        if let Some(name) = ancestor.file_name() {
            rest.push(name.to_os_string());
        }
        ancestor = parent;
    }
    forms
}

#[cfg(test)]
#[path = "locate_tests.rs"]
mod tests;
