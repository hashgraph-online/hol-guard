//! The credential files a bubblewrap workspace hides: each one found by name
//! under a bound root, and the target of each credential-named link.

use super::{patterns, MAX_ENTRIES, MAX_MASKS};
use regex::Regex;
use std::path::{Path, PathBuf};

/// The most argument bytes one launch passes, counting each argument's
/// terminator and pointer. The kernel shares its limit, at least 2 MiB on
/// Linux, with the environment; half of it leaves the environment room.
pub(super) const ARGV_BUDGET: usize = 1024 * 1024;
pub(super) const TOO_LONG: &str =
    "The workspace sandbox needs more mounts than one launch can pass.";

/// Whether `argv` fits the launch budget. Each walk keeps its own masks
/// within budget, but many roots together can still pass the kernel's limit,
/// and a mask is never dropped to fit.
pub(super) fn fits(argv: &[String]) -> bool {
    let pointer = std::mem::size_of::<usize>();
    argv.iter()
        .map(|argument| argument.len() + 1 + pointer)
        .sum::<usize>()
        <= ARGV_BUDGET
}

/// What a directory the walk cannot enumerate does to the walk.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Unreadable {
    /// The workspace and the checkout it shares: a root Guard cannot read
    /// whole is one it cannot promise to hold the credentials of, and the
    /// launch is refused.
    Refuse,
    /// A granted dependency tree: the command is already authorized to run,
    /// so refusing here would trade the review the grant removes for an
    /// error. The directory is hidden whole instead, which withholds more
    /// than naming the files inside it would, never less.
    Hide,
}

/// `directory` hidden whole, in place of every mask and every unwalked
/// directory below it. A mask below it would otherwise be mounted onto a path
/// the empty directory does not hold, which fails the launch. False once the
/// masks pass their budget, which a hidden directory counts against as a
/// named credential does: each one is a mount of its own.
fn hide(directory: &Path, masks: &mut Vec<(PathBuf, bool)>, pending: &mut Vec<PathBuf>) -> bool {
    masks.retain(|(path, _)| !path.starts_with(directory));
    pending.retain(|path| !path.starts_with(directory));
    masks.push((directory.to_path_buf(), true));
    masks.len() <= MAX_MASKS
}

/// Add one mask unless a mask already covers it: many credential-named links
/// to one file need one mount, and only distinct mounts count against the
/// budget. A directory mask replaces every mask and unwalked directory below
/// it, since the empty directory mounted there hides them all, so the budget
/// counts the mounts the launch will make. Each link still counts toward the
/// entry budget.
fn add(
    masks: &mut Vec<(PathBuf, bool)>,
    pending: &mut Vec<PathBuf>,
    path: PathBuf,
    directory: bool,
) {
    let covered = masks
        .iter()
        .any(|(existing, hidden)| *existing == path || (*hidden && path.starts_with(existing)));
    if covered {
        return;
    }
    if directory {
        masks.retain(|(existing, _)| !existing.starts_with(&path));
        pending.retain(|existing| !existing.starts_with(&path));
    }
    masks.push((path, directory));
}

/// Whether a directory mask already hides `path` whole.
fn hidden(masks: &[(PathBuf, bool)], path: &Path) -> bool {
    masks
        .iter()
        .any(|(existing, directory)| *directory && path.starts_with(existing))
}

/// Credential files and directories already inside `root`. Each is hidden
/// behind an empty read-only mount, which also keeps it from being renamed or
/// deleted. A directory the walk cannot enumerate is handled as `unreadable`
/// says. `None` when `root` is too large to walk or holds too many.
pub(super) fn credential_masks(
    root: &Path,
    unreadable: Unreadable,
) -> Option<Vec<(PathBuf, bool)>> {
    let credentials: Vec<Regex> = patterns()
        .iter()
        .map(|pattern| Regex::new(pattern).ok())
        .collect::<Option<_>>()?;
    let mut masks: Vec<(PathBuf, bool)> = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    let mut visited = 0usize;
    let hides = |directory: &Path| unreadable == Unreadable::Hide && directory != root;
    while let Some(directory) = pending.pop() {
        if hidden(&masks, &directory) {
            continue;
        }
        let listing = match std::fs::read_dir(&directory) {
            Ok(listing) => listing,
            Err(_) if hides(&directory) => {
                if !hide(&directory, &mut masks, &mut pending) {
                    return None;
                }
                continue;
            }
            Err(_) => return None,
        };
        for entry in listing {
            visited += 1;
            if visited > MAX_ENTRIES {
                return None;
            }
            let named = entry.ok().and_then(|entry| {
                entry
                    .file_type()
                    .ok()
                    .map(|file_type| (entry.path(), file_type))
            });
            let Some((path, file_type)) = named else {
                if hides(&directory) {
                    if !hide(&directory, &mut masks, &mut pending) {
                        return None;
                    }
                    break;
                }
                return None;
            };
            let text = path.to_string_lossy();
            if credentials.iter().any(|pattern| pattern.is_match(&text)) {
                if file_type.is_dir() || file_type.is_file() {
                    add(&mut masks, &mut pending, path, file_type.is_dir());
                } else if file_type.is_symlink() {
                    // A credential-named link reads through to its target, so
                    // the target is what is hidden. A target outside this root
                    // is reachable in the box only through another bound root,
                    // where it can be read by its own name anyway.
                    if let Some(target) = std::fs::canonicalize(&path)
                        .ok()
                        .filter(|target| target.starts_with(root))
                    {
                        let directory = target.is_dir();
                        if directory || target.is_file() {
                            add(&mut masks, &mut pending, target, directory);
                        }
                    }
                }
                if masks.len() > MAX_MASKS {
                    return None;
                }
                // A link that hides the directory being listed, or one of its
                // ancestors, ends the listing: nothing more below it is
                // mounted, so counting it would only spend the entry budget.
                if hidden(&masks, &directory) {
                    break;
                }
            } else if file_type.is_dir() {
                pending.push(path);
            }
        }
    }
    masks.sort();
    Some(masks)
}

/// Masks found by the walks, settled for one launch: a Guard home inside the
/// workspace hidden whole, duplicates and masks inside a hidden directory
/// dropped. Returns the masks and the committed, secret-free documents they
/// named, which are bound read-only over themselves instead of hidden.
pub(super) fn settle(
    mut masks: Vec<(PathBuf, bool)>,
    workspace: &Path,
    guard_home: Option<&Path>,
) -> (Vec<(PathBuf, bool)>, Vec<PathBuf>) {
    // A Guard home inside the workspace is hidden whole; the overlay check
    // refuses any change under it.
    if let Some(guard_home) = guard_home
        .and_then(|guard_home| crate::contained_entry::guard_home_within(workspace, guard_home))
        .filter(|guard_home| guard_home.is_dir())
    {
        masks.retain(|(path, _)| !path.starts_with(&guard_home));
        masks.push((guard_home, true));
    }
    masks.sort();
    masks.dedup();
    // A mask inside a hidden directory has nothing to mount over.
    let hidden: Vec<PathBuf> = masks
        .iter()
        .filter(|(_, directory)| *directory)
        .map(|(path, _)| path.clone())
        .collect();
    masks.retain(|(path, _)| {
        !hidden
            .iter()
            .any(|directory| path != directory && path.starts_with(directory))
    });
    // A committed, secret-free document those patterns name, which the read
    // review already opens, is bound read-only over itself instead of being
    // hidden, so a recursive search can read it and nothing can write,
    // replace or rename it. Only a file the walk itself masked, outside every
    // hidden directory, is reopened.
    let documents: Vec<PathBuf> =
        crate::pretool::search_scope_tracked::sandbox_readable_documents(workspace)
            .into_iter()
            .filter(|document| {
                masks.contains(&(document.clone(), false))
                    && !masks
                        .iter()
                        .any(|(path, directory)| *directory && document.starts_with(path))
            })
            .collect();
    masks.retain(|(path, directory)| *directory || !documents.contains(path));
    (masks, documents)
}

/// The mounts for settled masks: an empty read-only directory over each
/// hidden directory, `/dev/null` over each hidden file, and each reopened
/// document bound read-only over itself.
pub(super) fn mount_argv(masks: Vec<(PathBuf, bool)>, documents: Vec<PathBuf>) -> Vec<String> {
    let mut argv = Vec::new();
    for (path, directory) in masks {
        let path = path.to_string_lossy().into_owned();
        if directory {
            argv.extend([
                "--tmpfs".to_owned(),
                path.clone(),
                "--remount-ro".to_owned(),
                path,
            ]);
        } else {
            argv.extend(["--ro-bind".to_owned(), "/dev/null".to_owned(), path]);
        }
    }
    for document in documents {
        let document = document.to_string_lossy().into_owned();
        argv.extend(["--ro-bind".to_owned(), document.clone(), document]);
    }
    argv
}

/// Hide each repository's own `post-merge` hook, which a fast-forward, merge
/// or pull would start. Git ignores its status, so it gates nothing, and Git
/// skips a hook that is not executable, as the null device is not. Only a
/// regular file already there is covered: a mount on a missing path would
/// create it in the overlay. A tracked `core.hooksPath` directory is not
/// covered, because a mount there would show as a change to the work tree.
pub(super) fn post_merge_hook_argv(git_directories: &[&Path]) -> Vec<String> {
    let mut argv = Vec::new();
    for git in git_directories {
        let hook = git.join("hooks/post-merge");
        if std::fs::symlink_metadata(&hook).is_ok_and(|meta| meta.file_type().is_file()) {
            argv.extend([
                "--ro-bind".to_owned(),
                "/dev/null".to_owned(),
                hook.to_string_lossy().into_owned(),
            ]);
        }
    }
    argv
}

#[cfg(test)]
mod post_merge_tests {
    use super::*;

    /// Only a hook already there is hidden, never a path a mount would create.
    #[test]
    fn only_an_existing_post_merge_hook_is_hidden() {
        let root = std::env::temp_dir().join(format!("guard-post-merge-{}", std::process::id()));
        let git = root.join(".git");
        std::fs::create_dir_all(git.join("hooks")).unwrap();
        assert!(post_merge_hook_argv(&[&git]).is_empty());
        std::fs::write(git.join("hooks/post-merge"), "#!/bin/sh\n").unwrap();
        let hook = git.join("hooks/post-merge").to_string_lossy().into_owned();
        assert_eq!(
            post_merge_hook_argv(&[&git]),
            ["--ro-bind", "/dev/null", hook.as_str()]
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
