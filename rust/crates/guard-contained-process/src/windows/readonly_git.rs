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
        // The prepared pack, index and config count against the same limits
        // as the copied state, so an oversized copy leaves no repository.
        let mut charge = |bytes: usize| -> io::Result<()> {
            budget.entries += 1;
            budget.bytes = budget.bytes.saturating_add(bytes);
            if budget.entries > git.max_entries || budget.bytes > git.max_bytes {
                return Err(super::budget_exceeded());
            }
            Ok(())
        };
        for (relative, bytes) in git.files {
            bound_fs::relative_components(relative)?;
            let destination = target.join(relative);
            if let Some(parent) = destination.parent() {
                for directory in parent.ancestors().take_while(|path| *path != target) {
                    if !directory.exists() {
                        charge(0)?;
                    }
                }
                fs::create_dir_all(parent)?;
            }
            charge(bytes.len())?;
            fs::write(destination, bytes)?;
        }
        charge(git.config.len())?;
        // An unborn repository has no prepared pack, but Git still requires
        // its object directory. Create an empty directory, never copy live objects.
        let objects = target.join("objects");
        if !objects.is_dir() {
            if budget.entries >= git.max_entries {
                return Err(super::budget_exceeded());
            }
            fs::create_dir(&objects)?;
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
        && fs::canonicalize(worktree.join(back))? == fs::canonicalize(&link)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unborn_repository_keeps_an_empty_object_directory() {
        let fixture = tempfile::tempdir().unwrap();
        let workspace = fixture.path().join("workspace");
        let snapshot = fixture.path().join("snapshot");
        let source = workspace.join(".git");
        fs::create_dir_all(source.join("refs").join("heads")).unwrap();
        fs::create_dir(source.join("objects")).unwrap();
        fs::create_dir(&snapshot).unwrap();
        fs::write(source.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(
            source.join("objects").join("synthetic-sentinel"),
            b"withheld",
        )
        .unwrap();

        let keep = |relative: &Path| {
            relative
                .components()
                .next()
                .is_some_and(|part| matches!(part.as_os_str().to_str(), Some("HEAD" | "refs")))
        };
        copy_git_metadata(
            &workspace,
            &snapshot,
            &GitMetadata {
                keep: &keep,
                config: b"[core]\n\trepositoryformatversion = 0\n",
                files: &[],
                max_entries: 1000,
                max_bytes: 16 * 1024,
            },
        );
        let copied = snapshot.join(".git");
        assert!(copied.join("HEAD").is_file());
        assert!(copied.join("config").is_file());
        assert!(copied.join("objects").is_dir());
        assert_eq!(fs::read_dir(copied.join("objects")).unwrap().count(), 0);
    }

    #[test]
    fn supplied_files_over_the_byte_budget_leave_no_repository() {
        let fixture = tempfile::tempdir().unwrap();
        let workspace = fixture.path().join("workspace");
        let snapshot = fixture.path().join("snapshot");
        let source = workspace.join(".git");
        fs::create_dir_all(source.join("refs").join("heads")).unwrap();
        fs::create_dir(&snapshot).unwrap();
        fs::write(source.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        let keep = |relative: &Path| {
            relative
                .components()
                .next()
                .is_some_and(|part| matches!(part.as_os_str().to_str(), Some("HEAD" | "refs")))
        };
        let pack = vec![(PathBuf::from("objects/pack/prepared.pack"), vec![0u8; 4096])];
        let metadata = |max_bytes| GitMetadata {
            keep: &keep,
            config: b"[core]\n",
            files: &pack,
            max_entries: 1000,
            max_bytes,
        };

        copy_git_metadata(&workspace, &snapshot, &metadata(1024));
        assert!(!snapshot.join(".git").exists());

        copy_git_metadata(&workspace, &snapshot, &metadata(64 * 1024));
        assert!(snapshot.join(".git/objects/pack/prepared.pack").is_file());
    }

    #[test]
    fn linked_worktree_with_a_relative_backlink_is_followed() {
        let fixture = tempfile::tempdir().unwrap();
        let repository = fixture.path().join("main").join(".git");
        let admin = repository.join("worktrees").join("feature");
        let workspace = fixture.path().join("feature");
        fs::create_dir_all(&admin).unwrap();
        fs::create_dir_all(&workspace).unwrap();
        fs::write(
            workspace.join(".git"),
            b"gitdir: ../main/.git/worktrees/feature\n",
        )
        .unwrap();
        fs::write(admin.join("commondir"), b"../..\n").unwrap();
        fs::write(admin.join("gitdir"), b"../../../../feature/.git\n").unwrap();

        let (found, linked) = git_directories(&workspace).unwrap();
        assert_eq!(found, fs::canonicalize(&repository).unwrap());
        assert_eq!(linked, Some(fs::canonicalize(&admin).unwrap()));
    }
}
