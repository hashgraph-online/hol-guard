//! Gating hooks that are the same file as a withheld one. Git says nothing
//! when it skips a hook it may not start, so a box either keeps the gating
//! hook running without starting the withheld one, or does not run at all.

use super::linux_box::git_directories;
#[cfg(target_os = "macos")]
use super::linux_box::WITHHELD_HOOKS;
use super::*;
#[cfg(unix)]
use crate::restricted_command::RestrictedPytestError;
#[cfg(unix)]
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
#[cfg(unix)]
pub(crate) fn unservable_hooks() -> RestrictedPytestError {
    RestrictedPytestError::new(
        PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
        "The workspace sandbox cannot keep this repository's gating Git hooks running without also running its post-merge or post-checkout hook.",
    )
}

/// The files a macOS box for `workspace` refuses as the workspace's own
/// `post-merge` and `post-checkout` hooks. The launch and the check ahead of
/// it both ask here, so they agree on what a gating hook may not share.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn refused_by_name(workspace: &Path) -> Vec<PathBuf> {
    let mut refused = resolve(workspace).refused;
    refused.extend(refused_checkout(workspace));
    refused
}

/// Whether a box for `workspace` can keep its gating hooks. Linux runs them
/// from a stand-in folder, so only unknown hooks stop it there.
pub(crate) fn box_serves_hooks(workspace: &Path) -> bool {
    box_serves_repository(workspace, workspace)
}

/// [`box_serves_hooks`] for `repository`, the workspace's own or one in it.
pub(crate) fn box_serves_repository(repository: &Path, workspace: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        shared_hooks(repository, workspace, &refused_by_name(workspace)) != SharedHooks::Unservable
    }
    #[cfg(not(target_os = "macos"))]
    {
        !matches!(
            box_hooks(repository, workspace),
            BoxHooks::Replaced { folder: None, .. }
        )
    }
}

/// Where `repository`'s hooks are when [`hooks_folder`] cannot say: a
/// submodule's `.git` file, say. Off where Git finds no repository to run a
/// hook from, and `None` only where an include, a `hook.` section, an
/// unreadable file or a form this reader does not take leaves them unknown.
pub(super) fn nested_hooks_folder(repository: &Path) -> Option<HooksFolder> {
    let marker = repository.join(".git");
    if marker.is_file() {
        box_config(&marker).ok()?;
    }
    let Some(directories) = git_directories(repository) else {
        return Some(HooksFolder::Off);
    };
    let files = match counted_configs(&directories)? {
        Counted::Rejected => return Some(HooksFolder::Off),
        Counted::Files(files) => files,
    };
    let texts = files.into_iter().map(|(_, text)| text).collect();
    hooks_folder_in(repository, directories.into_iter().next()?, texts)
}

/// Where `repository`'s hooks are, whatever kind of repository it is.
pub(super) fn any_hooks_folder(repository: &Path) -> Option<HooksFolder> {
    memo::hooks(repository, || {
        hooks_folder(repository).or_else(|| nested_hooks_folder(repository))
    })
}

/// The folder each of `repositories` has Git look in for hooks, where its
/// configuration says.
pub(crate) fn hooks_folders<'a>(
    repositories: impl Iterator<Item = &'a PathBuf>,
) -> std::collections::BTreeSet<PathBuf> {
    repositories
        .filter_map(|repository| {
            let found = any_hooks_folder(repository);
            match found? {
                HooksFolder::At { folder, .. } => Some(folder),
                HooksFolder::Off => None,
            }
        })
        .collect()
}

/// The files inside `workspace` that the withheld hooks of the repositories
/// nested in it lead to, for macOS to refuse as well: the pattern for nested
/// hooks reads a file's own name, and a link's target may have any. A file a
/// gating hook of any of them leads to is left out, since Git would skip that
/// hook without a word.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn refused_nested(
    nested: &std::collections::BTreeSet<PathBuf>,
    workspace: &Path,
) -> Vec<PathBuf> {
    let Ok(workspace) = workspace.canonicalize() else {
        return Vec::new();
    };
    let targets = |folders: &std::collections::BTreeSet<PathBuf>, names: &[&str]| {
        folders
            .iter()
            .flat_map(|folder| names.iter().map(move |name| folder.join(name)))
            .filter_map(|hook| hook.canonicalize().ok())
            .filter(|target| target.starts_with(&workspace) && target.is_file())
            .collect::<std::collections::BTreeSet<PathBuf>>()
    };
    let withheld = targets(&hooks_folders(nested.iter()), &super::WITHHELD_HOOKS);
    if withheld.is_empty() {
        return Vec::new();
    }
    let every = hooks_folders(nested.iter().chain(std::iter::once(&workspace)));
    let gating = targets(&every, GATING_HOOKS);
    withheld.difference(&gating).cloned().collect()
}

/// Only the hooks folder Git really uses for `repository` counts. A gating
/// hook is reopened only when the box cannot write that folder, so no link
/// planted in it can name a program to reopen, and never when the box refuses
/// the file it leads to as a hook of the workspace itself.
#[cfg(target_os = "macos")]
pub(crate) fn shared_hooks(
    repository: &Path,
    workspace: &Path,
    refused_files: &[PathBuf],
) -> SharedHooks {
    let none = SharedHooks::Reopen(Vec::new());
    let found = any_hooks_folder(repository);
    let (folder, git) = match found {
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
        let refused = refused_files.contains(&target);
        if refused || (!unwritable && (patterned || withheld.contains(&target))) {
            return SharedHooks::Unservable;
        }
        if patterned && !reopened.contains(&target) {
            reopened.push(target);
        }
    }
    SharedHooks::Reopen(reopened)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn shared_hooks(
    _repository: &Path,
    _workspace: &Path,
    _refused_files: &[PathBuf],
) -> SharedHooks {
    SharedHooks::Reopen(Vec::new())
}
