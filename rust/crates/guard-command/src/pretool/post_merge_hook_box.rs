//! The hooks a Linux box runs when hiding one file is not enough. Linux cannot
//! refuse a single program, and hiding a hook Git tracks would change the work
//! tree, so the box's Git is pointed at a stand-in folder instead. That covers
//! a merge the command text does not name, such as one inside a script file or
//! a build target.

use super::{entries, ignores_itself, linked_worktree_dirs};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

/// A repository configuration larger than this is not read.
pub(crate) const MAX_BOX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// What a Linux box does with the repository's hooks.
#[derive(Debug, PartialEq)]
pub(crate) enum BoxHooks {
    /// The configured folder cannot start a tracked `post-merge` hook.
    AsConfigured,
    /// The box's Git reads a stand-in folder: every hook of the named folder
    /// except `post-merge`, or no hook when the folder cannot be resolved.
    Replaced {
        folder: Option<PathBuf>,
        configs: Vec<PathBuf>,
    },
}

/// The bytes of one plain configuration file, or `None` when it is missing.
pub(crate) fn box_config(path: &Path) -> Result<Option<Vec<u8>>, ()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
        Ok(metadata) if !metadata.is_file() => return Err(()),
        Ok(_) => {}
    }
    let mut bytes = Vec::new();
    crate::pretool::regular_file::open_regular(path)
        .map_err(|_| ())?
        .take(MAX_BOX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    (bytes.len() as u64 <= MAX_BOX_CONFIG_BYTES)
        .then_some(Some(bytes))
        .ok_or(())
}

pub(crate) fn box_hooks(root: &Path) -> BoxHooks {
    let directories = match fs::symlink_metadata(root.join(".git")) {
        Ok(metadata) if metadata.is_dir() => vec![root.join(".git")],
        Ok(_) => match linked_worktree_dirs(root) {
            Some((common, admin)) => vec![common, admin],
            None => return BoxHooks::AsConfigured,
        },
        Err(_) => return BoxHooks::AsConfigured,
    };
    let mut configs = vec![directories[0].join("config")];
    configs.extend(
        directories
            .iter()
            .map(|directory| directory.join("config.worktree"))
            .filter(|path| fs::symlink_metadata(path).is_ok()),
    );
    match folder_to_replace(root, &directories[0], &configs) {
        Some(folder) => BoxHooks::Replaced { folder, configs },
        None => BoxHooks::AsConfigured,
    }
}

/// `None` leaves the configuration alone; `Some(None)` runs no hook at all.
fn folder_to_replace(root: &Path, git: &Path, configs: &[PathBuf]) -> Option<Option<PathBuf>> {
    let mut configured = None;
    for path in configs {
        let Ok(bytes) = box_config(path) else {
            return Some(None);
        };
        let Some(found) = entries(&String::from_utf8_lossy(&bytes.unwrap_or_default())) else {
            return Some(None);
        };
        for (section, key, value) in found {
            if section.starts_with("include") && key == "path" {
                return Some(None);
            }
            if section == "core" && key == "hookspath" {
                configured = Some(value);
            }
        }
    }
    if configured.as_deref() == Some("/dev/null") {
        return None;
    }
    let (Ok(root), Ok(git)) = (root.canonicalize(), git.canonicalize()) else {
        return Some(None);
    };
    let default = git.join("hooks");
    let folder = match configured {
        None => default.clone(),
        Some(value) if value.is_empty() || value.starts_with('~') => return Some(None),
        Some(value) => root.join(value),
    };
    let folder = folder.canonicalize().unwrap_or(folder);
    if !folder.starts_with(&root) && !folder.starts_with(&git) {
        return Some(None);
    }
    let kept = folder == default || ignores_itself(&folder);
    let named = folder.join("post-merge");
    let hideable = match fs::symlink_metadata(&named) {
        Err(error) if error.kind() == ErrorKind::NotFound => true,
        Err(_) => false,
        Ok(metadata) => named
            .canonicalize()
            .is_ok_and(|target| !metadata.file_type().is_symlink() || target.starts_with(&git)),
    };
    (!(kept && hideable)).then_some(Some(folder))
}
