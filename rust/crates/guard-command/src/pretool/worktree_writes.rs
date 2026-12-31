use crate::runtime_read_paths::canonicalize_text;
use std::path::{Path, PathBuf};

/// The file or folder a write to `target` lands on, through every link, or
/// `None` when that cannot be told. Callers compare the result with the names
/// that are protected, so a new name must be the one the system will use.
pub(super) fn canonical_write_target(target: &Path) -> Option<PathBuf> {
    let mut existing = target;
    let mut missing = Vec::new();
    loop {
        match existing.symlink_metadata() {
            Ok(_) => {
                // Resolve existing links, including the ancestor of a new subtree.
                // Dangling links and non-directory ancestors are not new paths.
                let canonical = std::fs::canonicalize(existing).ok()?;
                if missing.is_empty() {
                    return canonical.is_file().then_some(canonical);
                }
                if !canonical.is_dir() {
                    return None;
                }
                return Some(
                    missing
                        .iter()
                        .rev()
                        .fold(canonical, |path, name| path.join(name)),
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = existing.file_name()?;
                if cfg!(windows) && !name.to_str().is_some_and(windows_keeps) {
                    return None;
                }
                missing.push(name.to_os_string());
                existing = existing.parent()?;
            }
            Err(_) => return None,
        }
    }
}

/// Whether Windows creates a file under this name as it is written. It drops a
/// dot or a space at the end and takes a colon for a data stream, so a write to
/// `AGENTS.md.` lands on `AGENTS.md`.
pub(super) fn windows_keeps(name: &str) -> bool {
    !name.ends_with(['.', ' ']) && !name.contains(':')
}

// A matching repository name is not proof. Git's common directory and the
// registered worktree backlink must agree after resolving every symlink.
pub(super) fn same_repository_worktree(workspace: &Path, target: &Path) -> bool {
    let Some((source_root, source)) = repository_common_directory(workspace) else {
        return false;
    };
    linked_worktree(target).is_some_and(|(root, common)| root != source_root && common == source)
}

/// Whether `target` is a linked worktree of a repository whose shared Git
/// directory lies inside `workspace`: a session opened on a folder of
/// checkouts may enter a sibling worktree of one of them, but not an
/// unrelated repository outside the folder.
pub(super) fn worktree_of_repository_under(workspace: &Path, target: &Path) -> bool {
    linked_worktree(target).is_some_and(|(_, common)| common.starts_with(workspace))
}

/// Whether `target` lies in a linked worktree of a repository kept inside the
/// session folder. A session opened on a folder of checkouts is not itself a
/// repository, so [`same_repository_worktree`] never holds there, yet the
/// `git worktree add /tmp/<name>` checkout of one of those repositories is the
/// same work. A folder holding the home directory proves nothing: every
/// repository on the machine would be "inside" it.
pub(super) fn session_folder_worktree(
    workspace: &Path,
    target: &Path,
    home_dir: Option<&str>,
) -> bool {
    home_dir
        .and_then(|home| std::fs::canonicalize(home).ok())
        .is_some_and(|home| !home.starts_with(workspace) && !home.starts_with(target))
        && worktree_of_repository_under(workspace, target)
}

/// The checkout root and shared Git directory of the linked worktree holding
/// `target`, when its registration links back to it.
fn linked_worktree(target: &Path) -> Option<(PathBuf, PathBuf)> {
    // The nearest ancestor holding a `.git` entry owns the target, exactly as
    // it does in `primary_checkout_of_worktree`. A nested checkout keeps its
    // own identity: its `.git` is a directory, so it is not a worktree of this
    // repository, and the enclosing worktree's gitfile further up the path
    // does not answer for it.
    let root = target
        .ancestors()
        .find(|root| root.join(".git").symlink_metadata().is_ok())?;
    let admin = bounded_git_metadata(&root.join(".git"))
        .and_then(|text| {
            text.trim()
                .strip_prefix("gitdir: ")
                .map(|path| root.join(path))
        })
        .and_then(|path| std::fs::canonicalize(path).ok())?;
    let common = bounded_git_metadata(&admin.join("commondir"))
        .and_then(|path| std::fs::canonicalize(admin.join(path.trim())).ok())?;
    (admin.starts_with(common.join("worktrees"))
        && bounded_git_metadata(&admin.join("gitdir"))
            .and_then(|path| std::fs::canonicalize(admin.join(path.trim())).ok())
            .is_some_and(|backlink| backlink == root.join(".git")))
    .then(|| (root.to_path_buf(), common))
}

/// Whether `target` lies in the primary checkout whose `.git` the linked
/// worktree holding `workspace` shares.
///
/// [`same_repository_worktree`] proves the other direction, a session in the
/// primary checkout reaching a linked worktree, and it cannot answer this one:
/// it requires the target's `.git` to be a gitfile, which the primary
/// checkout's never is. A session that runs from a worktree and reads the
/// checkout it was cut from is the same repository seen from the other side,
/// and that is the ordinary shape of agent work, so the proof holds both ways.
pub(super) fn primary_checkout_of_worktree(workspace: &Path, target: &Path) -> bool {
    let Some(common) = linked_worktree_common_dir(workspace) else {
        return false;
    };
    let Some(primary) = common.parent() else {
        return false;
    };
    // The nearest ancestor holding a `.git` entry owns the target. A nested
    // checkout or another worktree therefore answers for itself rather than
    // borrowing the primary checkout's identity from further up the path.
    let Some(root) = target
        .ancestors()
        .find(|root| root.join(".git").symlink_metadata().is_ok())
    else {
        return false;
    };
    root.join(".git").is_dir()
        && std::fs::canonicalize(root).is_ok_and(|resolved| resolved == primary)
}

/// The shared git directory of the linked worktree that contains `workspace`.
/// The worktree's admin entry must sit under `<common>/worktrees` and its
/// `gitdir` backlink must name this checkout, so a stray `.git` file cannot
/// nominate an unrelated directory.
pub(in crate::pretool) fn linked_worktree_common_dir(workspace: &Path) -> Option<PathBuf> {
    let root = workspace
        .ancestors()
        .find(|root| root.join(".git").symlink_metadata().is_ok())?;
    let text = bounded_git_metadata(&root.join(".git"))?;
    let admin = std::fs::canonicalize(root.join(text.trim().strip_prefix("gitdir: ")?)).ok()?;
    let common = bounded_git_metadata(&admin.join("commondir"))
        .and_then(|path| std::fs::canonicalize(admin.join(path.trim())).ok())?;
    let backlink = bounded_git_metadata(&admin.join("gitdir"))
        .and_then(|path| std::fs::canonicalize(admin.join(path.trim())).ok())?;
    let root = std::fs::canonicalize(root).ok()?;
    (common.file_name() == Some(".git".as_ref())
        && admin.starts_with(common.join("worktrees"))
        && backlink == root.join(".git"))
    .then_some(common)
}

/// The shared Git directory and admin entry of the linked worktree rooted at
/// `root`, both canonical. `root/.git` must be a plain gitfile naming an
/// admin entry directly under `<common>/worktrees` whose `gitdir` backlink
/// names it, the common directory must be a checkout's `.git`, and neither
/// may hold the other.
pub(crate) fn linked_worktree_dirs(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let root = canonicalize_text(root).ok()?;
    if !root.join(".git").symlink_metadata().ok()?.is_file() {
        return None;
    }
    let text = bounded_git_metadata(&root.join(".git"))?;
    let admin = canonicalize_text(&root.join(text.trim().strip_prefix("gitdir: ")?)).ok()?;
    let common = bounded_git_metadata(&admin.join("commondir"))
        .and_then(|path| canonicalize_text(&admin.join(path.trim())).ok())?;
    let backlink = bounded_git_metadata(&admin.join("gitdir"))
        .and_then(|path| canonicalize_text(&admin.join(path.trim())).ok())?;
    (common.file_name() == Some(".git".as_ref())
        && common.is_dir()
        && admin.parent() == Some(common.join("worktrees").as_path())
        && backlink == root.join(".git")
        && !root.starts_with(&common)
        && !common.starts_with(&root))
    .then_some((common, admin))
}

pub(in crate::pretool) fn repository_common_directory(
    workspace: &Path,
) -> Option<(PathBuf, PathBuf)> {
    for root in workspace.ancestors() {
        let marker = root.join(".git");
        if marker.is_dir() {
            return std::fs::canonicalize(marker)
                .ok()
                .map(|common| (root.to_path_buf(), common));
        }
        if let Some(text) = bounded_git_metadata(&marker) {
            let admin =
                std::fs::canonicalize(root.join(text.trim().strip_prefix("gitdir: ")?)).ok()?;
            return bounded_git_metadata(&admin.join("commondir"))
                .and_then(|path| std::fs::canonicalize(admin.join(path.trim())).ok())
                .map(|common| (root.to_path_buf(), common));
        }
    }
    None
}

pub(in crate::pretool) fn bounded_git_metadata(path: &Path) -> Option<String> {
    use std::io::Read;
    // A named pipe would block File::open until a writer appears and hold a
    // resident worker past the request deadline. Open without blocking, then
    // keep only a regular file.
    let file = super::regular_file::open_regular(path).ok()?;
    let mut text = String::new();
    file.take(4097).read_to_string(&mut text).ok()?;
    (text.len() <= 4096).then_some(text)
}

#[cfg(test)]
#[path = "worktree_writes_tests.rs"]
mod tests;
