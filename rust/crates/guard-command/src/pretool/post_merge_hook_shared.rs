//! Gating hooks that are the same file as a withheld one. Git says nothing
//! when it skips a hook it may not start, so a box either keeps the gating
//! hook running without starting the withheld one, or does not run at all.

#[cfg(target_os = "macos")]
use super::linux_box::{git_directories, WITHHELD_HOOKS};
use super::*;
use crate::restricted_command::RestrictedPytestError;
use crate::restricted_pytest::PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE;

/// What a macOS box does about one repository's gating hooks.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, PartialEq)]
pub(crate) enum SharedHooks {
    /// Gating hooks the rules for withheld ones also match, to be allowed.
    Reopen(Vec<PathBuf>),
    /// No box can keep every gating hook and still withhold the others.
    Unservable,
}

/// The error for a box that would skip a gating hook.
pub(crate) fn unservable_hooks() -> RestrictedPytestError {
    RestrictedPytestError::new(
        PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
        "The workspace sandbox cannot keep this repository's gating Git hooks running without also running its post-merge or post-checkout hook.",
    )
}

/// Whether a box for `workspace` can keep its gating hooks. Linux runs them
/// from a stand-in folder, so only unknown hooks stop it there.
pub(crate) fn box_serves_hooks(workspace: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        shared_hooks(workspace, workspace) != SharedHooks::Unservable
    }
    #[cfg(not(target_os = "macos"))]
    {
        !matches!(
            box_hooks(workspace, workspace),
            BoxHooks::Replaced { folder: None, .. }
        )
    }
}

/// Only the hooks folder Git really uses for `repository` counts. A gating
/// hook is reopened only when the box cannot write that folder, so no link
/// planted in it can name a program to reopen, and never when the merge route
/// refused the file it leads to.
#[cfg(target_os = "macos")]
pub(crate) fn shared_hooks(repository: &Path, workspace: &Path) -> SharedHooks {
    let none = SharedHooks::Reopen(Vec::new());
    let found = match hooks_folder(repository) {
        Some(found) => Some(found),
        // A submodule's `.git` file, which names no shared directory.
        None if repository.join(".git").is_file() && linked_worktree_dirs(repository).is_none() => {
            let Some(mut directories) = git_directories(repository) else {
                return none;
            };
            submodule_hooks_folder(repository, directories.remove(0))
        }
        None => None,
    };
    let (folder, git) = match found {
        None if fs::symlink_metadata(repository.join(".git")).is_err() => return none,
        None => return SharedHooks::Unservable,
        Some(HooksFolder::Off) => return none,
        Some(HooksFolder::At { folder, git, .. }) => (folder, git),
    };
    let Ok(workspace_real) = workspace.canonicalize() else {
        return SharedHooks::Unservable;
    };
    // The box writes no hook under a `.git` directory's own `hooks` folder.
    let unwritable = folder == git.join("hooks")
        && folder
            .components()
            .any(|part| part.as_os_str().eq_ignore_ascii_case(".git"));
    let merge_refused = resolve(workspace).refused;
    let withheld: Vec<PathBuf> = WITHHELD_HOOKS
        .iter()
        .filter_map(|name| folder.join(name).canonicalize().ok())
        .collect();
    let mut reopened = Vec::new();
    for name in GATING_HOOKS {
        let Ok(target) = folder.join(name).canonicalize() else {
            continue;
        };
        // What the pattern for nested repositories' hooks matches.
        let patterned = target.starts_with(&workspace_real)
            && target.parent() != Some(workspace_real.as_path())
            && target.file_name().is_some_and(|file| {
                WITHHELD_HOOKS
                    .iter()
                    .any(|hook| file.eq_ignore_ascii_case(hook))
            });
        let refused = merge_refused.contains(&target);
        if refused || (!unwritable && (patterned || withheld.contains(&target))) {
            return SharedHooks::Unservable;
        }
        if patterned && !reopened.contains(&target) {
            reopened.push(target);
        }
    }
    SharedHooks::Reopen(reopened)
}

#[cfg(target_os = "macos")]
fn submodule_hooks_folder(repository: &Path, git: PathBuf) -> Option<HooksFolder> {
    let mut texts = Vec::new();
    for file in ["config", "config.worktree"] {
        if let Some(bytes) = box_config(&git.join(file)).ok()? {
            texts.push(String::from_utf8(bytes).ok()?);
        }
    }
    hooks_folder_in(repository, git, texts)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn shared_hooks(_repository: &Path, _workspace: &Path) -> SharedHooks {
    SharedHooks::Reopen(Vec::new())
}
