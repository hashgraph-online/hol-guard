//! The repository configuration files the workspace sandbox reads for a work
//! tree: `.git/config` and any `config.worktree` beside it.
use super::read_config;
use std::fs;
use std::path::{Path, PathBuf};

/// `Ok(None)` when `root` has no repository, `Ok(Some(text))` for a plain,
/// bounded `.git/config`, and `Err` for anything this reader cannot reason
/// about (symlinked `.git`, a gitfile other than a verified linked worktree's,
/// oversized or binary config). A `config.worktree`, which Git also reads,
/// is `Err` here too: callers that judge what a repository's remotes are
/// need one file. A linked worktree reads its shared repository's
/// configuration, and the admin entry's `config.worktree` as well.
pub(crate) fn repository_config(root: &Path) -> Result<Option<String>, ()> {
    let Some(mut texts) = repository_configs(root)? else {
        return Ok(None);
    };
    if texts.len() > 1 {
        return Err(());
    }
    Ok(texts.pop())
}

/// Every configuration text Git may read for the work tree `root`: first
/// `config` (empty when missing), then each plain, bounded `config.worktree`
/// in the Git directory, or in a linked worktree's shared repository and
/// admin entry. `Ok(None)` without a repository; `Err` as in
/// [`repository_config`], or for a `config.worktree` that is a link, a
/// special file, oversized or binary.
pub(crate) fn repository_configs(root: &Path) -> Result<Option<Vec<String>>, ()> {
    let git = root.join(".git");
    let directories: Vec<PathBuf> = match fs::symlink_metadata(&git) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
        Ok(metadata) if metadata.is_dir() => vec![git],
        Ok(metadata) if metadata.is_file() => {
            let (common, admin) =
                super::super::worktree_writes::linked_worktree_dirs(root).ok_or(())?;
            vec![common, admin]
        }
        Ok(_) => return Err(()),
    };
    let mut texts = vec![read_config(&directories[0].join("config"), false)?.unwrap_or_default()];
    for directory in &directories {
        if let Some(text) = read_config(&directory.join("config.worktree"), false)? {
            texts.push(text);
        }
    }
    Ok(Some(texts))
}
