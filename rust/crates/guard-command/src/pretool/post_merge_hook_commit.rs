//! A commit that would meet a gating hook the macOS box cannot read. The box
//! closes a script that is also a `post-merge` or `post-checkout` hook, so
//! such a commit would only fail there. It keeps its review instead. Anything
//! this does not see still fails closed in the box.

use super::linux_box::WITHHELD_HOOKS;
use super::shared::hooks_folders;
use super::{program_name, repository_configs, spelled};
use crate::CanonicalCommandV1;
use std::path::{Path, PathBuf};

/// The gating hooks each Git command may run.
const RUNS: &[(&str, &[&str])] = &[
    (
        "commit",
        &[
            "pre-commit",
            "prepare-commit-msg",
            "commit-msg",
            "post-commit",
        ],
    ),
    (
        "merge",
        &["pre-merge-commit", "prepare-commit-msg", "commit-msg"],
    ),
    (
        "pull",
        &[
            "pre-merge-commit",
            "prepare-commit-msg",
            "commit-msg",
            "pre-rebase",
        ],
    ),
    (
        "cherry-pick",
        &["prepare-commit-msg", "commit-msg", "post-commit"],
    ),
    (
        "revert",
        &["prepare-commit-msg", "commit-msg", "post-commit"],
    ),
    (
        "rebase",
        &[
            "pre-rebase",
            "post-rewrite",
            "pre-commit",
            "prepare-commit-msg",
            "commit-msg",
            "post-commit",
        ],
    ),
    (
        "am",
        &["applypatch-msg", "pre-applypatch", "post-applypatch"],
    ),
    ("push", &["pre-push"]),
    ("gc", &["pre-auto-gc"]),
];

/// Hooks any command that writes a ref or the index may run.
const EVERY_WRITE: &[&str] = &["reference-transaction", "post-index-change"];
const WRITES: &[&str] = &[
    "add",
    "am",
    "branch",
    "checkout",
    "cherry-pick",
    "commit",
    "fetch",
    "merge",
    "mv",
    "pull",
    "rebase",
    "reset",
    "restore",
    "revert",
    "rm",
    "stash",
    "switch",
    "tag",
    "update-ref",
];

/// Whether the box cannot run `verb`'s gating hooks in `repository`.
fn closed_to(repository: &Path, verb: &str) -> bool {
    let repository = repository.to_path_buf();
    let Some(folder) = hooks_folders(std::iter::once(&repository)).pop_first() else {
        return false;
    };
    let files = |names: &[&str]| -> Vec<_> {
        names
            .iter()
            .filter_map(|name| identity(&folder.join(name)))
            .collect()
    };
    let withheld = files(&WITHHELD_HOOKS);
    let runs = RUNS
        .iter()
        .find(|(name, _)| *name == verb)
        .map_or(&[][..], |(_, hooks)| hooks);
    let written = if WRITES.contains(&verb) {
        EVERY_WRITE
    } else {
        &[]
    };
    files(runs)
        .iter()
        .chain(&files(written))
        .any(|file| withheld.contains(file))
}

#[cfg(unix)]
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

#[cfg(not(unix))]
fn identity(_path: &Path) -> Option<(u64, u64)> {
    None
}

/// The repository `directory` is in, no higher than `workspace`.
fn repository_of(directory: &Path, workspace: &Path) -> PathBuf {
    directory
        .canonicalize()
        .ok()
        .and_then(|real| {
            real.ancestors()
                .take_while(|folder| folder.starts_with(workspace))
                .find(|folder| folder.join(".git").exists())
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(|| workspace.to_path_buf())
}

/// `verb` itself, or the Git commands an alias of that name spells.
fn verbs(repository: &Path, verb: &str) -> Vec<String> {
    let mut found = vec![verb.to_owned()];
    if let Ok(Some(configs)) = repository_configs(repository) {
        let alias = verb.to_ascii_lowercase();
        found.extend(
            configs
                .iter()
                .filter_map(|text| super::entries(text))
                .flatten()
                .filter(|(section, key, _)| section == "alias" && *key == alias)
                .flat_map(|(_, _, value)| {
                    value
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                }),
        );
    }
    found
}

fn closed_for(directory: &Path, workspace: &Path, verb: &str) -> bool {
    let repository = repository_of(directory, workspace);
    verbs(&repository, verb)
        .iter()
        .any(|verb| closed_to(&repository, verb))
}

/// `directory` after `operand`, where the word names one plainly.
fn entered(directory: &Path, operand: Option<&String>) -> Option<PathBuf> {
    let operand = operand?;
    let hidden = operand == "-" || operand.contains(['$', '`', '*', '?', '~']);
    (!hidden).then(|| directory.join(operand))
}

/// Whether Git, run from `directory` with `arguments`, meets a closed hook.
fn git_meets(arguments: &[String], directory: &Path, workspace: &Path) -> bool {
    let mut directory = directory.to_path_buf();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "-C" => match entered(&directory, words.next()) {
                Some(next) => directory = next,
                None => directory = workspace.to_path_buf(),
            },
            "-c" | "--config-env" | "--git-dir" | "--work-tree" => {
                words.next();
            }
            option if option.starts_with('-') => {}
            verb => return closed_for(&directory, workspace, verb),
        }
    }
    false
}

/// The command a dashed program such as `git-commit` runs.
fn dashed(word: &str) -> Option<String> {
    program_name(word).strip_prefix("git-").map(str::to_owned)
}

/// Words the parser did not take apart: `git` and, later, a command of its,
/// or one dashed program.
fn spelled_meets(text: &[String], cwd: &Path, workspace: &Path) -> bool {
    let words: Vec<&str> = spelled(text).collect();
    if words
        .iter()
        .filter_map(|word| dashed(word))
        .any(|verb| closed_for(cwd, workspace, &verb))
    {
        return true;
    }
    let Some(git) = words.iter().position(|word| program_name(word) == "git") else {
        return false;
    };
    // A word naming a directory may be where `cd` or `-C` goes.
    let entered = words
        .iter()
        .map(|word| cwd.join(word))
        .filter(|directory| directory.join(".git").exists());
    let directories: Vec<PathBuf> = [cwd.to_path_buf()].into_iter().chain(entered).collect();
    words[git + 1..].iter().any(|verb| {
        directories
            .iter()
            .any(|directory| closed_for(directory, workspace, verb))
    })
}

/// Whether any word of the command names Git, read from the model alone.
fn names_git(model: &CanonicalCommandV1) -> bool {
    let is_git = |word: &str| program_name(word) == "git" || dashed(word).is_some();
    let spells = |text: &[String]| spelled(text).any(is_git);
    spells(std::slice::from_ref(&model.normalized_text))
        || model.segments.iter().any(|segment| {
            segment.executable.as_deref().is_some_and(is_git) || spells(&segment.arguments)
        })
}

fn meets_a_closed_hook(model: &CanonicalCommandV1, cwd: &Path, workspace: &Path) -> bool {
    // Every admission asks this; a command without Git reads no file.
    if !names_git(model) {
        return false;
    }
    let Ok(workspace) = workspace.canonicalize() else {
        return false;
    };
    if model.segments.is_empty() {
        return spelled_meets(
            std::slice::from_ref(&model.normalized_text),
            cwd,
            &workspace,
        );
    }
    let mut directory = cwd.to_path_buf();
    model.segments.iter().any(
        |segment| match segment.executable.as_deref().map(program_name) {
            Some("cd" | "pushd") => {
                directory = entered(&directory, segment.arguments.last())
                    .unwrap_or_else(|| workspace.clone());
                false
            }
            Some("git") => git_meets(&segment.arguments, &directory, &workspace),
            Some(program) if program.starts_with("git-") => {
                closed_for(&directory, &workspace, &program[4..])
            }
            _ => spelled_meets(&segment.arguments, &directory, &workspace),
        },
    )
}

/// Only macOS closes the shared file: Linux runs the gating hooks from a
/// folder that leaves the withheld names out.
pub(crate) fn shared_commit_keeps_review(
    model: &CanonicalCommandV1,
    cwd: &Path,
    workspace: &Path,
) -> bool {
    cfg!(target_os = "macos") && meets_a_closed_hook(model, cwd, workspace)
}

#[cfg(all(test, unix))]
#[path = "post_merge_hook_commit_tests.rs"]
mod tests;
