//! The `post-merge` hook a merge or pull would start inside the workspace
//! sandbox. Git ignores the hook's status, so it gates nothing and the merge
//! succeeds without it. The hook is found as the sandbox's Git finds it: from
//! the repository's own configuration, since the sandbox sees no other.

use super::workspace_git_config::{entries, repository_configs};
use super::worktree_writes::linked_worktree_dirs;
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[path = "post_merge_hook_box.rs"]
mod linux_box;
pub(crate) use linux_box::{box_config, box_hooks, BoxHooks};

/// What the sandbox can do about the hook of the repository at one root.
#[derive(Default)]
pub(crate) struct PostMergeHook {
    /// A merge sent to the sandbox cannot run the hook.
    pub(crate) sandbox_safe: bool,
    /// Paths macOS refuses to start: the named hook and what it links to.
    pub(crate) refused: Vec<PathBuf>,
    /// Files Linux can hide without changing a file Git tracks.
    pub(crate) hidden: Vec<PathBuf>,
}

/// Anything unreadable or unresolved leaves the hook unsafe for the sandbox.
pub(crate) fn resolve(root: &Path) -> PostMergeHook {
    inspect(root).unwrap_or_default()
}

fn inspect(root: &Path) -> Option<PostMergeHook> {
    let mut configured = None;
    for text in repository_configs(root).ok()?? {
        for (section, key, value) in entries(&text)? {
            // An include can name the hooks folder; a `hook.` section can
            // name a hook command without any file.
            if (section.starts_with("include") && key == "path") || section.starts_with("hook") {
                return None;
            }
            if section == "core" && key == "hookspath" {
                configured = Some(value);
            }
        }
    }
    if configured.as_deref() == Some("/dev/null") {
        return Some(PostMergeHook {
            sandbox_safe: true,
            ..PostMergeHook::default()
        });
    }
    let git = linked_worktree_dirs(root).map_or_else(|| root.join(".git"), |(common, _)| common);
    let git = git.canonicalize().ok()?;
    let root = root.canonicalize().ok()?;
    let default = git.join("hooks");
    let folder = match configured {
        None => default.clone(),
        Some(value) if value.is_empty() || value.starts_with('~') => return None,
        Some(value) => root.join(value),
    };
    let folder = match folder.canonicalize() {
        Ok(real) => real,
        Err(error)
            if error.kind() == ErrorKind::NotFound && fs::symlink_metadata(&folder).is_err() =>
        {
            folder
        }
        Err(_) => return None,
    };
    let inside = |path: &Path| path.starts_with(&root) || path.starts_with(&git);
    if !inside(&folder) {
        return None;
    }
    // A merge cannot add or change a hook in Git's own folder, or in a folder
    // that ignores all of itself, as Husky's generated one does.
    let kept = folder == default || ignores_itself(&folder);
    let named = folder.join("post-merge");
    let metadata = match fs::symlink_metadata(&named) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Some(PostMergeHook {
                sandbox_safe: kept,
                refused: vec![named],
                hidden: Vec::new(),
            });
        }
        Err(_) => return None,
    };
    let target = named.canonicalize().ok()?;
    // Refusing a program outside the repository would refuse it everywhere.
    if !inside(&target) {
        return None;
    }
    let hideable = !metadata.file_type().is_symlink() || target.starts_with(&git);
    let hidden = if kept && hideable && target.is_file() {
        vec![target.clone()]
    } else {
        Vec::new()
    };
    let mut refused = vec![named];
    if !refused.contains(&target) {
        refused.push(target);
    }
    Some(PostMergeHook {
        sandbox_safe: kept && (hideable || cfg!(target_os = "macos")),
        refused,
        hidden,
    })
}

fn ignores_itself(folder: &Path) -> bool {
    let file = folder.join(".gitignore");
    fs::symlink_metadata(&file).is_ok_and(|meta| meta.is_file() && meta.len() <= 1024)
        && fs::read_to_string(&file).is_ok_and(|text| {
            text.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .eq(["*"])
        })
}

fn same_directory(root: &Path, operand: &str) -> bool {
    root.join(operand)
        .canonicalize()
        .is_ok_and(|real| root.canonicalize().is_ok_and(|root| root == real))
}

fn program_name(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// The words an argument list spells, including those inside a quoted script.
fn spelled<'a>(arguments: &'a [String]) -> impl Iterator<Item = &'a str> {
    arguments
        .iter()
        .flat_map(|argument| {
            argument.split(|c: char| !(c.is_ascii_alphanumeric() || "_./=-".contains(c)))
        })
        .filter(|word| !word.is_empty())
}

fn names_a_merge<'a>(words: impl IntoIterator<Item = &'a str>) -> bool {
    words
        .into_iter()
        .any(|word| matches!(word.rsplit('=').next(), Some("merge" | "pull")))
}

/// A program that is not Git but whose words name `git` and then a merge, a
/// pull or an alias for one may start it: a launcher, an inline script or
/// interpreter code. Where it starts Git is known only when nothing before the
/// name can move it.
fn wrapped_merge<'a>(words: impl IntoIterator<Item = &'a str>, root: &Path) -> Option<bool> {
    let mut elsewhere = false;
    let mut words = words.into_iter();
    for word in words.by_ref() {
        if program_name(word) == "git" {
            let rest: Vec<&str> = words.collect();
            let merges = names_a_merge(rest.iter().copied())
                || rest.iter().any(|word| merge_alias(root, word));
            return merges.then_some(elsewhere);
        }
        elsewhere |= matches!(word, "-C" | "cd" | "pushd")
            || word.starts_with("--chdir")
            || word.starts_with("GIT_");
    }
    None
}

/// Whether the repository's configuration makes this subcommand an alias that
/// merges or pulls.
fn merge_alias(root: &Path, subcommand: &str) -> bool {
    let Ok(Some(configs)) = repository_configs(root) else {
        return false;
    };
    let subcommand = subcommand.to_ascii_lowercase();
    configs
        .iter()
        .filter_map(|text| entries(text))
        .flatten()
        .any(|(section, key, value)| {
            section == "alias"
                && key == subcommand
                && value
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|word| matches!(word, "merge" | "pull"))
        })
}

/// Git's merge or pull, and whether it may run against another repository or
/// configuration than the one at the sandbox root.
fn merge_segment(segment: &CommandSegmentV1, root: &Path) -> Option<bool> {
    if program_name(segment.executable.as_deref()?) != "git" {
        return wrapped_merge(spelled(&segment.arguments), root);
    }
    let mut elsewhere = false;
    let mut aliased = false;
    let mut words = segment.arguments.iter().map(String::as_str);
    while let Some(word) = words.next() {
        match word {
            "merge" | "pull" => return Some(elsewhere),
            "-C" => elsewhere |= !words.next().is_some_and(|dir| same_directory(root, dir)),
            "-c" | "--config-env" => {
                elsewhere = true;
                let setting = words.next().unwrap_or_default();
                aliased |= setting.starts_with("alias.")
                    && setting
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|word| matches!(word, "merge" | "pull"));
            }
            "--git-dir" | "--work-tree" => {
                elsewhere = true;
                words.next();
            }
            word if word.starts_with('-') => elsewhere |= word.contains('='),
            word => return (aliased || merge_alias(root, word)).then_some(elsewhere),
        }
    }
    None
}

/// Whether a `git merge` or `git pull` the command spells out keeps its review
/// because the sandbox could not keep the `post-merge` hook from running. A
/// script file or build target that merges is not seen here.
pub(crate) fn keeps_review(model: &CanonicalCommandV1, root: &Path) -> bool {
    // The parser leaves a command it cannot take apart with no segments, such
    // as one behind `env`, `nohup` or a redirect: its words are read instead.
    let merges: Vec<bool> = if model.segments.is_empty() {
        wrapped_merge(spelled(std::slice::from_ref(&model.normalized_text)), root)
            .into_iter()
            .collect()
    } else {
        model
            .segments
            .iter()
            .filter_map(|segment| merge_segment(segment, root))
            .collect()
    };
    if merges.is_empty() {
        return false;
    }
    let moves = model
        .segments
        .iter()
        .any(|segment| matches!(segment.executable.as_deref(), Some("cd" | "pushd")));
    moves || merges.contains(&true) || !resolve(root).sandbox_safe
}

/// The sentence an agent gets after a sandboxed merge whose hook was skipped.
pub fn skipped_post_merge_notice(command: &str, root: &Path) -> Option<&'static str> {
    let mut words = command.split_whitespace();
    let merges = words.any(|word| word.rsplit('/').next() == Some("git"))
        && words.any(|word| matches!(word, "merge" | "pull"));
    (merges && resolve(root).refused.iter().any(|hook| hook.exists())).then_some(
        "HOL Guard: the merge finished, and the repository's post-merge hook was not run in the sandbox.",
    )
}

#[cfg(all(test, unix))]
#[path = "post_merge_hook_tests.rs"]
mod tests;
