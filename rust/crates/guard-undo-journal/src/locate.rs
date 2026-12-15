//! Finding the record that holds an absolute path.
//!
//! Records hold paths relative to the root they were taken in, which is
//! stored resolved. A person names a path as they see it, perhaps after it
//! was deleted, so the path is resolved the way the filesystem would, as
//! far as it exists.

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

/// The forms `path` is compared in. The first resolves it as the
/// filesystem does: each existing component with its links followed before
/// a `..` after it is applied, so `link/..` leaves the link's target, not
/// the link's directory. Past the first missing component (a deleted path)
/// the rest is folded by name. The second, only for a path with no `..`,
/// is the path as given, for a root recorded under a name a link now
/// replaces. A relative path has no form.
fn forms(path: &Path) -> Vec<PathBuf> {
    if !path.is_absolute() {
        return Vec::new();
    }
    let mut resolved = PathBuf::from("/");
    let mut missing = false;
    let mut climbs = false;
    for part in path.components() {
        match part {
            Component::RootDir | Component::Prefix(_) | Component::CurDir => {}
            Component::ParentDir => {
                climbs = true;
                resolved.pop();
                // Back above the missing component: what exists from here on
                // is resolved again.
                missing = std::fs::symlink_metadata(&resolved).is_err();
            }
            Component::Normal(name) => {
                resolved.push(name);
                if !missing {
                    match resolved.canonicalize() {
                        Ok(real) => resolved = real,
                        Err(_) => missing = true,
                    }
                }
            }
        }
    }
    let mut forms = vec![resolved];
    if !climbs {
        let given: PathBuf = path
            .components()
            .filter(|part| !matches!(part, Component::CurDir))
            .collect();
        if given != forms[0] {
            forms.push(given);
        }
    }
    forms
}

#[cfg(test)]
#[path = "locate_tests.rs"]
mod tests;
