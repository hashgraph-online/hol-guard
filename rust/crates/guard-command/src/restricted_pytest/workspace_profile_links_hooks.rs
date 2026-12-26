//! The scripts a box leaves readable because a gating Git hook runs them.
//!
//! A hook that is a link to another file protects that file, and a box that
//! could not read it would fail every commit. Such a file keeps its write
//! denial and loses only its read denial. It stays closed when anything else
//! protects it: a credential name on it or on a link to it, a protected link
//! outside a hooks folder, or a `post-merge` or `post-checkout` name, since
//! Seatbelt judges the file behind a link and no box may run those.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::{credential_named, FileId, PLACEHOLDER_ROOT};
use crate::pretool::post_merge_hook::{hooks_folders, GATING_HOOKS, WITHHELD_HOOKS};

/// One name the walk met that decides whether a file may be read.
struct Name {
    path: PathBuf,
    protected: bool,
    credential: bool,
}

#[derive(Default)]
pub(super) struct HookScripts(Vec<Name>);

fn named_as(path: &Path, hooks: &[&str]) -> bool {
    path.file_name()
        .is_some_and(|file| hooks.iter().any(|hook| file.eq_ignore_ascii_case(hook)))
}

impl HookScripts {
    /// `protected` says whether a protected or credential pattern names it.
    pub(super) fn note(&mut self, root: &Path, path: &Path, relative: &str, protected: bool) {
        let credential = credential_named(root, relative);
        if protected
            || credential
            || named_as(path, &WITHHELD_HOOKS)
            || named_as(path, GATING_HOOKS)
        {
            self.0.push(Name {
                path: path.to_path_buf(),
                protected,
                credential,
            });
        }
    }

    /// The files a gating hook of a repository's hooks folder leads to that
    /// nothing else closes.
    pub(super) fn scripts(
        &self,
        roots: &[PathBuf],
        nested: &BTreeSet<PathBuf>,
    ) -> BTreeSet<FileId> {
        // The walk names a file under its real folders, so compare real ones.
        let folders: BTreeSet<PathBuf> = hooks_folders(roots.iter().chain(nested))
            .iter()
            .filter_map(|folder| folder.canonicalize().ok())
            .collect();
        let credentials = regex::RegexSet::new(crate::credential_patterns::patterns()).ok();
        let (mut gating, mut closed) = (BTreeSet::new(), BTreeSet::new());
        for name in &self.0 {
            let Ok(metadata) = std::fs::metadata(&name.path) else {
                continue;
            };
            let id = (metadata.dev(), metadata.ino());
            let hooked = name
                .path
                .parent()
                .is_some_and(|parent| folders.contains(parent));
            let relative = roots
                .iter()
                .find_map(|root| name.path.strip_prefix(root).ok())
                .map(|relative| format!("{PLACEHOLDER_ROOT}/{}", relative.to_string_lossy()));
            let credential = name.credential
                || match (&credentials, &relative) {
                    (Some(set), Some(relative)) => set.is_match(relative),
                    _ => true,
                };
            let link = std::fs::symlink_metadata(&name.path)
                .is_ok_and(|entry| entry.file_type().is_symlink());
            if credential || named_as(&name.path, &WITHHELD_HOOKS) {
                closed.insert(id);
            } else if hooked && named_as(&name.path, GATING_HOOKS) {
                gating.insert(id);
            } else if !hooked && name.protected && (link || metadata.nlink() > 1) {
                closed.insert(id);
            }
        }
        gating.retain(|id| !closed.contains(id));
        gating
    }
}

/// Every directory between a root and each withheld name. Seatbelt matches
/// the path an operation names, so a directory renamed away would carry a
/// withheld name to a path no rule covers. These are pinned against writes.
pub(in crate::restricted_pytest) fn alias_ancestors(
    roots: &[&Path],
    aliases: &[PathBuf],
) -> Vec<PathBuf> {
    let roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect();
    let mut pinned: BTreeSet<PathBuf> = BTreeSet::new();
    for alias in aliases {
        let Some(root) = roots.iter().find(|root| alias.starts_with(root)) else {
            continue;
        };
        pinned.extend(
            alias
                .ancestors()
                .skip(1)
                .take_while(|directory| directory != root && directory.starts_with(root))
                .map(Path::to_path_buf),
        );
    }
    pinned.into_iter().collect()
}

#[cfg(test)]
#[path = "workspace_profile_links_hooks_tests.rs"]
mod tests;
