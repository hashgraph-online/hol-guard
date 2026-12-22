//! The `post-merge` hook a merge or pull would start inside the workspace
//! sandbox, and the `post-checkout` hook, which the sandbox runs none of
//! either. Git ignores a `post-merge` hook's status, so it gates nothing and
//! the merge succeeds without it. The hook is found as the sandbox's Git finds it: from
//! the repository's own configuration, since the sandbox sees no other.

use super::workspace_git_config::{entries, repository_configs};
use super::worktree_writes::linked_worktree_dirs;
use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[path = "post_merge_hook_box.rs"]
mod linux_box;
use linux_box::shares_a_gating_hook;
#[path = "post_merge_hook_configs.rs"]
mod configs;
use configs::{counted_configs, Counted};
#[path = "post_merge_hook_memo.rs"]
pub(in crate::pretool) mod memo;
#[path = "post_merge_hook_shared.rs"]
mod shared;
pub(crate) use linux_box::WITHHELD_HOOKS;
pub(crate) use linux_box::{box_config, box_hooks, BoxHooks, GATING_HOOKS};
#[cfg(unix)]
pub(crate) use shared::unservable_hooks;
pub(crate) use shared::{box_serves_hooks, hooks_folders, shared_hooks, SharedHooks};
#[cfg(unix)]
pub(crate) use shared::{refused_by_name, refused_nested};
#[path = "post_merge_hook_commit.rs"]
mod commit;
pub(crate) use commit::{sets_an_alias, shared_commit_keeps_review, takes_a_value};
#[path = "post_merge_hook_unnameable.rs"]
mod unnameable;
#[cfg(unix)]
pub(crate) use shared::box_serves_repository;
pub(crate) use unnameable::unnameable_hook_keeps_review;

/// What the sandbox can do about the hook of the repository at one root.
#[derive(Default)]
pub(crate) struct PostMergeHook {
    /// A merge sent to the sandbox cannot run the hook.
    pub(crate) sandbox_safe: bool,
    /// Paths macOS refuses to start: the named hook and what it links to.
    pub(crate) refused: Vec<PathBuf>,
}

/// Anything unreadable or unresolved leaves the hook unsafe for the sandbox.
pub(crate) fn resolve(root: &Path) -> PostMergeHook {
    inspect(root).unwrap_or_default()
}

/// Where the repository's own configuration has Git look for hooks.
#[derive(Clone)]
enum HooksFolder {
    /// `core.hooksPath = /dev/null`.
    Off,
    At {
        folder: PathBuf,
        root: PathBuf,
        git: PathBuf,
    },
}

/// `None` when an include, a `hook.` section or an unreadable path leaves the
/// hooks unknown.
fn hooks_folder(root: &Path) -> Option<HooksFolder> {
    let marker = root.join(".git");
    let kind = fs::symlink_metadata(&marker).ok()?;
    let directories = if kind.is_dir() {
        vec![marker]
    } else if kind.is_file() {
        linked_worktree_dirs(root).map(|(common, admin)| vec![common, admin])?
    } else {
        return None;
    };
    let Counted::Files(files) = counted_configs(&directories)? else {
        return None;
    };
    let texts: Vec<String> = files.into_iter().map(|(_, text)| text).collect();
    if texts.iter().any(|text| text.contains('\u{fffd}')) {
        return None;
    }
    hooks_folder_in(root, directories.into_iter().next()?, texts)
}

/// [`hooks_folder`] for a repository whose Git directory and configuration
/// are already read.
fn hooks_folder_in(root: &Path, git: PathBuf, configs: Vec<String>) -> Option<HooksFolder> {
    let mut configured = None;
    for text in configs {
        for (section, key, value) in entries(&text)?.iter() {
            // An include can name the hooks folder; a `hook.` section can
            // name a hook command without any file.
            if (section.starts_with("include") && key == "path") || section.starts_with("hook") {
                return None;
            }
            if section == "core" && key == "hookspath" {
                configured = Some(value.clone());
            }
        }
    }
    if configured.as_deref() == Some("/dev/null") {
        return Some(HooksFolder::Off);
    }
    let git = git.canonicalize().ok()?;
    let root = root.canonicalize().ok()?;
    let folder = match configured {
        None => git.join("hooks"),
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
    Some(HooksFolder::At { folder, root, git })
}

/// The `post-checkout` paths macOS refuses to start: the named hook, present
/// or not, and a file of the repository it links to. Git skips a hook it may
/// not execute, so the checkout still succeeds. Nothing is named for a hook
/// linked to a program outside the repository: refusing that program would
/// refuse it everywhere in the box. Nor, on macOS, for a file a gating hook
/// shares: Seatbelt judges the file a link leads to, so refusing the link
/// alone would not stop the hook.
pub(crate) fn refused_checkout(root: &Path) -> Vec<PathBuf> {
    let Some(HooksFolder::At { folder, root, git }) = hooks_folder(root) else {
        return Vec::new();
    };
    let named = folder.join("post-checkout");
    match named.canonicalize() {
        // Linux leaves the hook out of a stand-in folder instead.
        Ok(target) if cfg!(target_os = "macos") && shares_a_gating_hook(&folder, &target) => {
            Vec::new()
        }
        Ok(target) if target == named => vec![named],
        Ok(target) if target.starts_with(&root) || target.starts_with(&git) => {
            vec![named, target]
        }
        Ok(_) => Vec::new(),
        Err(_) => vec![named],
    }
}

fn inspect(root: &Path) -> Option<PostMergeHook> {
    let (folder, root, git) = match hooks_folder(root)? {
        HooksFolder::Off => {
            return Some(PostMergeHook {
                sandbox_safe: true,
                ..PostMergeHook::default()
            })
        }
        HooksFolder::At { folder, root, git } => (folder, root, git),
    };
    let default = git.join("hooks");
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
            });
        }
        Err(_) => return None,
    };
    let target = named.canonicalize().ok()?;
    // Refusing a program outside the repository would refuse it everywhere.
    if !inside(&target) {
        return None;
    }
    // Seatbelt cannot stop this hook without stopping the gating one, so the
    // merge keeps its review.
    if cfg!(target_os = "macos") && shares_a_gating_hook(&folder, &target) {
        return Some(PostMergeHook::default());
    }
    let hideable = !metadata.file_type().is_symlink() || target.starts_with(&git);
    let mut refused = vec![named];
    if !refused.contains(&target) {
        refused.push(target);
    }
    Some(PostMergeHook {
        sandbox_safe: kept && (hideable || cfg!(target_os = "macos")),
        refused,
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

/// The base name of a program. A disk that ignores case starts Git under any
/// spelling of its name.
fn program_name(word: &str) -> &str {
    let name = word.rsplit('/').next().unwrap_or(word);
    if name.eq_ignore_ascii_case("git") {
        "git"
    } else {
        name
    }
}

/// The words an argument list spells, including those inside a quoted script.
pub(in crate::pretool) fn spelled(arguments: &[String]) -> impl Iterator<Item = &str> {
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
/// merges or pulls, itself or through other aliases.
fn merge_alias(root: &Path, subcommand: &str) -> bool {
    commit::verbs(root, subcommand)
        .iter()
        .any(|word| word != subcommand && matches!(word.as_str(), "merge" | "pull"))
}

/// Session variables that give Git another repository or configuration.
fn redirects_git(name: &str) -> bool {
    matches!(name, "GIT_DIR" | "GIT_WORK_TREE" | "GIT_COMMON_DIR") || configures_git(name)
}

fn configures_git(name: &str) -> bool {
    name.starts_with("GIT_CONFIG") && name != "GIT_CONFIG_NOSYSTEM"
}

/// Git's merge or pull, and whether it may run against another repository or
/// configuration than the one at the sandbox root.
fn merge_segment(segment: &CommandSegmentV1, root: &Path) -> Option<bool> {
    if program_name(segment.executable.as_deref()?) != "git" {
        return wrapped_merge(spelled(&segment.arguments), root);
    }
    let names = &segment.environment_names;
    let mut elsewhere = names.iter().any(|name| redirects_git(name));
    // An alias whose text is not in the command may merge.
    let mut aliased = names.iter().any(|name| configures_git(name));
    let mut words = segment.arguments.iter().map(String::as_str);
    while let Some(word) = words.next() {
        match word {
            "merge" | "pull" => return Some(elsewhere),
            "-C" => elsewhere |= !words.next().is_some_and(|dir| same_directory(root, dir)),
            "-c" => {
                elsewhere = true;
                let setting = words.next().unwrap_or_default();
                aliased |= commit::sets_an_alias(setting)
                    && (!setting.contains('=')
                        || setting.to_ascii_lowercase().starts_with("include")
                        || names_a_merging_alias(root, setting));
            }
            "--config-env" => {
                elsewhere = true;
                aliased |= words.next().is_some_and(commit::sets_an_alias);
            }
            option if commit::takes_a_value(option) => {
                elsewhere = true;
                words.next();
            }
            option if option.starts_with('-') => {
                elsewhere |= option.contains('=');
                aliased |= option
                    .strip_prefix("--config-env=")
                    .is_some_and(commit::sets_an_alias);
            }
            verb => return (aliased || merge_alias(root, verb)).then_some(elsewhere),
        }
    }
    None
}

/// Whether the text of a `-c alias.` setting merges or pulls, itself or
/// through an alias the repository has.
fn names_a_merging_alias(root: &Path, setting: &str) -> bool {
    setting
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| matches!(word, "merge" | "pull") || merge_alias(root, word))
}

/// Whether a `git merge` or `git pull` the command spells out keeps its review
/// because the sandbox could not keep the `post-merge` hook from running. A
/// script file or build target that merges is not seen here.
pub(crate) fn keeps_review(model: &CanonicalCommandV1, root: &Path) -> bool {
    let _pass = memo::begin();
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

/// The sentence an agent gets after a sandboxed command whose hook was
/// skipped. Git says nothing about a hook it may not start, so this does, when
/// a hook file is there. It names no path.
pub fn skipped_hook_notice(command: &str, root: &Path) -> Option<&'static str> {
    let words: Vec<&str> = command.split_whitespace().collect();
    let git = words
        .iter()
        .position(|word| word.rsplit('/').next() == Some("git"))?;
    let says = |verbs: &[&str]| words[git..].iter().any(|word| verbs.contains(word));
    if says(&["merge", "pull"]) && resolve(root).refused.iter().any(|hook| hook.exists()) {
        return Some(
            "HOL Guard: the merge finished, and the repository's post-merge hook was not run in the sandbox.",
        );
    }
    let checks_out = says(&[
        "checkout", "switch", "clone", "rebase", "bisect", "--rebase",
    ]) || words[git..]
        .windows(2)
        .any(|pair| pair == ["worktree", "add"]);
    (checks_out && refused_checkout(root).iter().any(|hook| hook.exists())).then_some(
        "HOL Guard: the command finished, and the repository's post-checkout hook was not run in the sandbox.",
    )
}

#[cfg(all(test, unix))]
#[path = "post_merge_hook_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "post_merge_hook_config_tests.rs"]
mod config_tests;
