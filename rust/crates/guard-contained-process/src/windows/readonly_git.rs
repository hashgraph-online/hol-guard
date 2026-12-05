//! The repository state copied into a read-only snapshot's `.git`, for a run
//! whose code starts Git.
use super::{copy_tree, Budget, GitMetadata, Limits, Linked, REPARSE_POINT};
use crate::bound_fs::{self, Directory};
use std::fs;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub(super) fn copy_git_metadata(workspace: &Path, snapshot: &Path, git: &GitMetadata<'_>) {
    let target = snapshot.join(".git");
    let copied = git_directories(workspace).and_then(|(repository, worktree)| {
        fs::create_dir(&target)?;
        let mut budget = Budget::default();
        // A linked worktree keeps its own HEAD and index; the repository's
        // belong to the main checkout.
        let own = |relative: &Path| {
            let name = relative.as_os_str().to_string_lossy().to_ascii_lowercase();
            name == "head" || name == "index" || name.starts_with("sharedindex.")
        };
        let shared =
            |relative: &Path| !(git.keep)(relative) || (worktree.is_some() && own(relative));
        copy_tree(
            &Directory::open(&repository)?,
            Path::new("."),
            &target,
            &git_limits(git, &shared),
            &mut budget,
        )?;
        if let Some(worktree) = &worktree {
            let private = |relative: &Path| !own(relative);
            copy_tree(
                &Directory::open(worktree)?,
                Path::new("."),
                &target,
                &git_limits(git, &private),
                &mut budget,
            )?;
        }
        for (relative, bytes) in git.files {
            bound_fs::relative_components(relative)?;
            let destination = target.join(relative);
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(destination, bytes)?;
        }
        fs::write(target.join("config"), git.config)
    });
    if copied.is_err() {
        let _ = fs::remove_dir_all(&target);
    }
}

fn git_limits<'a>(git: &GitMetadata<'_>, withhold: &'a dyn Fn(&Path) -> bool) -> Limits<'a> {
    Limits {
        withhold,
        linked: Linked::Skip,
        max_entries: git.max_entries,
        max_bytes: git.max_bytes,
    }
}

/// The longest `.git` file, `gitdir` or `commondir` file read.
const MAX_GIT_LINK_BYTES: u64 = 4096;

/// Where the workspace's Git state lives: the repository folder and, when the
/// workspace is a linked worktree, the worktree's own folder.
///
/// A linked worktree's `.git` is a file naming its folder inside the
/// repository's `worktrees`. It is followed only when that folder lies
/// there and its `gitdir` file names this `.git` back, as Git records every
/// worktree it adds, so a `.git` file cannot point the copy at an arbitrary
/// folder.
fn git_directories(workspace: &Path) -> io::Result<(PathBuf, Option<PathBuf>)> {
    let link = workspace.join(".git");
    let metadata = fs::symlink_metadata(&link)?;
    if metadata.file_type().is_symlink() || metadata.file_attributes() & REPARSE_POINT != 0 {
        return Err(bound_fs::changed());
    }
    if metadata.is_dir() {
        return Ok((link, None));
    }
    let named = read_git_link(&link)?;
    let named = named
        .strip_prefix("gitdir:")
        .ok_or_else(bound_fs::changed)?;
    let worktree = fs::canonicalize(workspace.join(named.trim()))?;
    let common = read_git_link(&worktree.join("commondir"))?;
    let repository = fs::canonicalize(worktree.join(common))?;
    let back = read_git_link(&worktree.join("gitdir"))?;
    let registered = worktree.parent() == Some(repository.join("worktrees").as_path())
        && fs::canonicalize(back)? == fs::canonicalize(&link)?;
    if !registered {
        return Err(bound_fs::changed());
    }
    Ok((repository, Some(worktree)))
}

/// One line naming a path, as Git writes it.
fn read_git_link(path: &Path) -> io::Result<String> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.file_attributes() & REPARSE_POINT != 0
        || metadata.len() > MAX_GIT_LINK_BYTES
    {
        return Err(bound_fs::changed());
    }
    let text = fs::read_to_string(path)?;
    let line = text.trim();
    if line.is_empty() || line.contains('\n') {
        return Err(bound_fs::changed());
    }
    Ok(line.to_owned())
}
