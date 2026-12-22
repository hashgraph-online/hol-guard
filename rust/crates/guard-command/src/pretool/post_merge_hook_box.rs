//! The hooks a Linux box runs when hiding one file is not enough. Linux cannot
//! refuse a single program, and hiding a hook Git tracks would change the work
//! tree, so the box's Git is pointed at a stand-in folder instead. That covers
//! a merge the command text does not name, such as one inside a script file or
//! a build target.

use super::{counted_configs, entries, ignores_itself, linked_worktree_dirs, Counted};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

/// The hooks no box runs.
pub(crate) const WITHHELD_HOOKS: [&str; 2] = ["post-merge", "post-checkout"];

/// Every other hook Git may start, each of which must still run.
pub(crate) const GATING_HOOKS: &[&str] = &[
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "pre-push",
    "pre-auto-gc",
    "post-rewrite",
    "reference-transaction",
    "post-index-change",
    "sendemail-validate",
    "fsmonitor-watchman",
    "push-to-checkout",
    "pre-receive",
    "update",
    "proc-receive",
    "post-receive",
    "post-update",
];

/// Whether a gating hook of `folder` is the same file as `target`, a resolved
/// path. Hiding or refusing that file would skip the gating hook too, and Git
/// says nothing when it skips one.
pub(crate) fn shares_a_gating_hook(folder: &Path, target: &Path) -> bool {
    GATING_HOOKS.iter().any(|name| {
        folder
            .join(name)
            .canonicalize()
            .is_ok_and(|real| real == target)
    })
}

/// A repository configuration larger than this is not read.
pub(crate) const MAX_BOX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// What a Linux box does with the repository's hooks.
#[derive(Debug, PartialEq)]
pub(crate) enum BoxHooks {
    /// The configured folder cannot start a tracked withheld hook. Any
    /// untracked one it holds is named, to be hidden.
    AsConfigured(Vec<PathBuf>),
    /// The box's Git reads a stand-in folder: every hook of the named folder
    /// except the withheld ones, or no hook when the folder cannot be resolved.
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

/// A section header with no closing bracket. Git refuses such a file and every
/// command in that repository with it, so no hook of it runs at all.
pub(super) fn git_rejects(text: &str) -> bool {
    crate::pretool::config_memo::parsed("git_rejects", text, holds_an_open_header)
}

fn holds_an_open_header(text: &str) -> bool {
    let mut continued = false;
    text.lines().any(|line| {
        let header = !continued && line.trim_start().starts_with('[') && !line.contains(']');
        continued = line.ends_with('\\');
        header
    })
}

/// The Git directories of the repository at `root`, its shared one first.
pub(super) fn git_directories(root: &Path) -> Option<Vec<PathBuf>> {
    let git = root.join(".git");
    if fs::metadata(&git).ok()?.is_dir() {
        return Some(vec![git]);
    }
    if let Some((common, admin)) = linked_worktree_dirs(root) {
        return Some(vec![common, admin]);
    }
    // A submodule's `.git` file names its directory and no shared one.
    let pointer = String::from_utf8(box_config(&git).ok()??).ok()?;
    let target = pointer.strip_prefix("gitdir:")?.trim();
    Some(vec![root.join(target).canonicalize().ok()?])
}

/// `workspace` is what the box can write; a repository nested in it may keep
/// its Git directory or hooks anywhere inside.
pub(crate) fn box_hooks(root: &Path, workspace: &Path) -> BoxHooks {
    let untouched = BoxHooks::AsConfigured(Vec::new());
    let Some(directories) = git_directories(root) else {
        return untouched;
    };
    // A nested repository whose directory is outside the box has no Git there.
    let outside = |directory: &PathBuf| {
        root != workspace
            && !directory
                .canonicalize()
                .is_ok_and(|real| real.starts_with(workspace))
    };
    if directories.iter().any(outside) {
        return untouched;
    }
    let (configs, texts): (Vec<PathBuf>, Vec<String>) = match counted_configs(&directories) {
        Some(Counted::Rejected) => return untouched,
        Some(Counted::Files(files)) => files.into_iter().unzip(),
        // Unknown: the box's Git runs no hook from any of them.
        None => {
            let mut configs = vec![directories[0].join("config")];
            configs.extend(
                directories
                    .iter()
                    .map(|directory| directory.join("config.worktree"))
                    .filter(|path| fs::symlink_metadata(path).is_ok()),
            );
            return BoxHooks::Replaced {
                folder: None,
                configs,
            };
        }
    };
    match inspect_box(root, workspace, &directories[0], &texts) {
        Verdict::Keep(hidden) => BoxHooks::AsConfigured(hidden),
        Verdict::Replace(folder) => BoxHooks::Replaced { folder, configs },
    }
}

enum Verdict {
    Keep(Vec<PathBuf>),
    /// `None` runs no hook at all.
    Replace(Option<PathBuf>),
}

fn inspect_box(root: &Path, workspace: &Path, git: &Path, texts: &[String]) -> Verdict {
    let mut configured = None;
    for text in texts {
        let Some(found) = entries(text) else {
            return Verdict::Replace(None);
        };
        for (section, key, value) in found.iter() {
            if section.starts_with("include") && key == "path" {
                return Verdict::Replace(None);
            }
            if section == "core" && key == "hookspath" {
                configured = Some(value.clone());
            }
        }
    }
    if configured.as_deref() == Some("/dev/null") {
        return Verdict::Keep(Vec::new());
    }
    let (Ok(root), Ok(workspace), Ok(git)) = (
        root.canonicalize(),
        workspace.canonicalize(),
        git.canonicalize(),
    ) else {
        return Verdict::Replace(None);
    };
    let default = git.join("hooks");
    let folder = match configured {
        None => default.clone(),
        Some(value) if value.is_empty() || value.starts_with('~') => return Verdict::Replace(None),
        Some(value) => root.join(value),
    };
    let folder = folder.canonicalize().unwrap_or(folder);
    if !folder.starts_with(&workspace) && !folder.starts_with(&git) {
        return Verdict::Replace(None);
    }
    let kept = folder == default || ignores_itself(&folder);
    let mut hidden = Vec::new();
    for name in WITHHELD_HOOKS {
        let named = folder.join(name);
        let metadata = match fs::symlink_metadata(&named) {
            Err(error) if error.kind() == ErrorKind::NotFound && kept => continue,
            Err(_) => return Verdict::Replace(Some(folder)),
            Ok(metadata) => metadata,
        };
        match named.canonicalize() {
            Ok(target)
                if kept
                    && (!metadata.file_type().is_symlink() || target.starts_with(&git))
                    && !shares_a_gating_hook(&folder, &target) =>
            {
                if target.is_file() && !hidden.contains(&target) {
                    hidden.push(target);
                }
            }
            _ => return Verdict::Replace(Some(folder)),
        }
    }
    Verdict::Keep(hidden)
}
