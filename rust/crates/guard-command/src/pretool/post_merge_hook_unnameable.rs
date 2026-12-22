//! A checkout or merge that would start a hook the macOS box cannot refuse.
//! Seatbelt refuses a program by the name of the file it really is, so a hook
//! that is a link to a shared script, or to a file outside the repository, is
//! not refused and would start in the box. The command keeps its review
//! instead. Work that starts no such hook is left alone, in that repository
//! too. A script file or build target that checks out is not seen here.

use super::commit::{any_git_command, Run};
use super::shared::nested_hooks_folder;
use super::{hooks_folder, refused_checkout, resolve, shares_a_gating_hook, HooksFolder};
use super::{PathBuf, WITHHELD_HOOKS};
use crate::CanonicalCommandV1;
use std::fs;
use std::path::Path;

const CHECKOUT: &[&str] = &["post-checkout"];
const MERGE: &[&str] = &["post-merge"];

/// The withheld hooks `verb` may start.
fn starts(run: &Run<'_>) -> &'static [&'static str] {
    let action = |name: &str| run.aliased || run.next == Some(name);
    match run.verb {
        "checkout" | "switch" | "rebase" | "bisect" => CHECKOUT,
        "stash" if action("branch") => CHECKOUT,
        "worktree" if action("add") => CHECKOUT,
        "merge" => MERGE,
        "pull" | "submodule" | "subtree" | "flow" => &WITHHELD_HOOKS,
        _ => &[],
    }
}

/// Whether one of `hooks` may start in a box for `workspace` when Git runs in
/// `repository`. Hooks that cannot be found count.
fn unnameable(repository: &Path, workspace: &Path, hooks: &[&str]) -> bool {
    let found = hooks_folder(repository).or_else(|| nested_hooks_folder(repository));
    let folder = match found {
        None => return true,
        Some(HooksFolder::Off) => return false,
        Some(HooksFolder::At { folder, .. }) => folder,
    };
    hooks.iter().any(|hook| {
        let named = folder.join(hook);
        let target = match named.canonicalize() {
            Ok(target) => target,
            // Nothing there, or a link to nothing: no hook starts.
            Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
        };
        if !fs::metadata(&target).is_ok_and(|metadata| metadata.is_file()) {
            return false;
        }
        // The gating hook must start, so its file is not refused.
        shares_a_gating_hook(&folder, &target)
            || !(patterned(&target, workspace) || refused(repository, workspace, hook, &target))
    })
}

/// Whether the box's rule for every folder below the workspace names `target`.
fn patterned(target: &Path, workspace: &Path) -> bool {
    target.starts_with(workspace)
        && target.parent() != Some(workspace)
        && target.file_name().is_some_and(|name| {
            WITHHELD_HOOKS
                .iter()
                .any(|hook| name.eq_ignore_ascii_case(hook))
        })
}

/// Whether the box refuses `target` as the workspace's own hook.
fn refused(repository: &Path, workspace: &Path, hook: &str, target: &Path) -> bool {
    if repository != workspace {
        return false;
    }
    let named: Vec<PathBuf> = if hook == "post-merge" {
        resolve(workspace).refused
    } else {
        refused_checkout(workspace)
    };
    named.iter().any(|path| path == target)
}

fn meets_an_unnameable_hook(model: &CanonicalCommandV1, cwd: &Path, workspace: &Path) -> bool {
    let Ok(workspace) = workspace.canonicalize() else {
        return false;
    };
    any_git_command(model, cwd, &workspace, &|run: &Run<'_>| {
        let hooks = starts(run);
        !hooks.is_empty() && (!run.known || unnameable(run.repository, &workspace, hooks))
    })
}

/// Only macOS refuses hooks by name: Linux runs the others from a folder that
/// leaves the withheld names out.
pub(crate) fn unnameable_hook_keeps_review(
    model: &CanonicalCommandV1,
    cwd: &Path,
    workspace: &Path,
) -> bool {
    cfg!(target_os = "macos") && meets_an_unnameable_hook(model, cwd, workspace)
}

#[cfg(all(test, unix))]
#[path = "post_merge_hook_unnameable_tests.rs"]
mod tests;
