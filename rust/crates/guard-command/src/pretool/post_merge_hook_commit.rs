//! A commit that would meet a gating hook the macOS box cannot read. The box
//! closes a script that is also a `post-merge` or `post-checkout` hook, so
//! such a commit would only fail there. It keeps its review instead. Anything
//! this does not see still fails closed in the box.

use super::configs::{counted_configs, Counted};
use super::linux_box::{git_directories, WITHHELD_HOOKS};
use super::shared::hooks_folders;
use super::{memo, program_name, repository_configs, spelled};
use crate::CanonicalCommandV1;
use std::collections::BTreeSet;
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

/// One Git command a call spells: what it runs and where.
pub(super) struct Run<'a> {
    pub(super) repository: &'a Path,
    /// Whether `repository` is the one Git will use, as far as the text says.
    pub(super) known: bool,
    pub(super) verb: &'a str,
    /// The word after the command.
    pub(super) next: Option<&'a str>,
    /// Whether an alias spells the command, so what follows it is not here.
    pub(super) aliased: bool,
}

type Check<'a> = dyn Fn(&Run<'_>) -> bool + 'a;

/// Git's options, ahead of its command, that take the next word.
pub(crate) fn takes_a_value(option: &str) -> bool {
    matches!(
        option,
        "-C" | "-c"
            | "--config-env"
            | "--git-dir"
            | "--work-tree"
            | "--namespace"
            | "--attr-source"
            | "--super-prefix"
    )
}

/// Whether a `-c` or `--config-env` setting can give a command an alias.
pub(crate) fn sets_an_alias(setting: &str) -> bool {
    let setting = setting.to_ascii_lowercase();
    setting.starts_with("alias.") || setting.starts_with("include")
}

/// The commands an alias whose text is not in the command may run.
const HIDDEN_ALIAS: [&str; 8] = [
    "commit", "merge", "rebase", "am", "push", "gc", "checkout", "pull",
];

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

/// `verb` itself, and the words every alias it leads to spells.
pub(super) fn verbs(repository: &Path, verb: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::from([verb.to_owned()]);
    let aliases = memo::aliases(repository, || aliases(repository));
    let mut pending = vec![verb.to_ascii_lowercase()];
    while let Some(name) = pending.pop() {
        for (_, value) in aliases.iter().filter(|(alias, _)| *alias == name) {
            for word in alias_words(value) {
                if found.insert(word.clone()) {
                    pending.push(word.to_ascii_lowercase());
                }
            }
        }
    }
    found
}

/// Every alias the configuration of `repository` sets, by its name.
fn aliases(repository: &Path) -> Vec<(String, String)> {
    let configs = match repository_configs(repository) {
        Ok(Some(configs)) => configs,
        Ok(None) => return Vec::new(),
        // A submodule's `.git` file, or a `.git` that is a link.
        Err(()) => match git_directories(repository).and_then(|found| counted_configs(&found)) {
            Some(Counted::Files(files)) => files.into_iter().map(|(_, text)| text).collect(),
            _ => return Vec::new(),
        },
    };
    configs
        .iter()
        .filter_map(|text| super::entries(text))
        .flat_map(|found| {
            let aliases = found.iter().filter(|(section, _, _)| section == "alias");
            let named = aliases.map(|(_, name, value)| (name.clone(), value.clone()));
            named.collect::<Vec<_>>()
        })
        .collect()
}

/// The words of an alias, `git-merge` read as `merge`.
fn alias_words(value: &str) -> impl Iterator<Item = String> + '_ {
    value
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|word| !word.is_empty())
        .map(|word| word.strip_prefix("git-").unwrap_or(word).to_owned())
}

/// Where a Git command starts, and whether the text says so plainly.
#[derive(Clone)]
struct Place {
    directory: PathBuf,
    known: bool,
}

impl Place {
    fn enter(&mut self, operand: Option<&String>, workspace: &Path) {
        match entered(&self.directory, operand) {
            Some(next) => self.directory = next,
            None => {
                self.directory = workspace.to_path_buf();
                self.known = false;
            }
        }
    }
}

fn found_for(
    place: &Place,
    workspace: &Path,
    verb: &str,
    next: Option<&str>,
    aliased: bool,
    check: &Check<'_>,
) -> bool {
    let repository = repository_of(&place.directory, workspace);
    verbs(&repository, verb).iter().any(|name| {
        check(&Run {
            repository: &repository,
            known: place.known,
            verb: name,
            next,
            aliased: aliased || name != verb,
        })
    })
}

/// `directory` after `operand`, where the word names one plainly.
fn entered(directory: &Path, operand: Option<&String>) -> Option<PathBuf> {
    let operand = operand?;
    let hidden = operand == "-" || operand.contains(['$', '`', '*', '?', '~']);
    (!hidden).then(|| directory.join(operand))
}

/// Whether `check` holds for the command Git runs from `place`.
fn git_meets(arguments: &[String], place: &Place, workspace: &Path, check: &Check<'_>) -> bool {
    let mut place = place.clone();
    let mut aliased: Vec<String> = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "-C" => place.enter(words.next(), workspace),
            "-c" => {
                let setting = words.next().map(String::as_str).unwrap_or_default();
                if sets_an_alias(setting) {
                    match setting.split_once('=') {
                        Some((name, value)) if !name.starts_with("include") => {
                            aliased.extend(alias_words(value));
                        }
                        _ => aliased.extend(HIDDEN_ALIAS.map(str::to_owned)),
                    }
                }
            }
            "--config-env" => {
                if words.next().is_some_and(|setting| sets_an_alias(setting)) {
                    aliased.extend(HIDDEN_ALIAS.map(str::to_owned));
                }
            }
            "--git-dir" | "--work-tree" => {
                place.known = false;
                words.next();
            }
            option if takes_a_value(option) => {
                words.next();
            }
            option if option.starts_with('-') => {
                if option
                    .strip_prefix("--config-env=")
                    .is_some_and(sets_an_alias)
                {
                    aliased.extend(HIDDEN_ALIAS.map(str::to_owned));
                }
                place.known &=
                    !option.starts_with("--git-dir=") && !option.starts_with("--work-tree=");
            }
            verb => {
                let next = words.next().map(String::as_str);
                return found_for(&place, workspace, verb, next, false, check)
                    || aliased
                        .iter()
                        .any(|verb| found_for(&place, workspace, verb, None, true, check));
            }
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
fn spelled_meets(text: &[String], place: &Place, workspace: &Path, check: &Check<'_>) -> bool {
    let words: Vec<&str> = spelled(text).collect();
    let moves = words.iter().any(|word| {
        matches!(*word, "cd" | "pushd" | "-C")
            || ["--git-dir", "--work-tree", "GIT_DIR="]
                .iter()
                .any(|name| word.starts_with(name))
    });
    let hidden = text.iter().any(|part| part.contains(['$', '`', '~']));
    let place = Place {
        directory: place.directory.clone(),
        known: place.known && !(moves && hidden),
    };
    if words.iter().enumerate().any(|(index, word)| {
        dashed(word).is_some_and(|verb| {
            found_for(
                &place,
                workspace,
                &verb,
                words.get(index + 1).copied(),
                false,
                check,
            )
        })
    }) {
        return true;
    }
    let Some(git) = words.iter().position(|word| program_name(word) == "git") else {
        return false;
    };
    // A word naming a directory may be where `cd` or `-C` goes.
    let entered = words
        .iter()
        .map(|word| place.directory.join(word))
        .filter(|directory| directory.join(".git").exists())
        .map(|directory| Place {
            directory,
            known: place.known,
        });
    let places: Vec<Place> = [place.clone()].into_iter().chain(entered).collect();
    words[git + 1..].iter().enumerate().any(|(index, verb)| {
        let next = words.get(git + index + 2).copied();
        places
            .iter()
            .any(|place| found_for(place, workspace, verb, next, false, check))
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

/// Whether `check` holds for any Git command the call spells.
pub(super) fn any_git_command(
    model: &CanonicalCommandV1,
    cwd: &Path,
    workspace: &Path,
    check: &Check<'_>,
) -> bool {
    // Every admission asks this; a command without Git reads no file.
    if !names_git(model) {
        return false;
    }
    let _pass = memo::begin();
    let Ok(workspace) = workspace.canonicalize() else {
        return false;
    };
    let mut place = Place {
        directory: cwd.to_path_buf(),
        known: true,
    };
    if model.segments.is_empty() {
        return spelled_meets(
            std::slice::from_ref(&model.normalized_text),
            &place,
            &workspace,
            check,
        );
    }
    model.segments.iter().any(
        |segment| match segment.executable.as_deref().map(program_name) {
            Some("cd" | "pushd") => {
                place.enter(segment.arguments.last(), &workspace);
                false
            }
            Some("git") => git_meets(&segment.arguments, &place, &workspace, check),
            Some(program) if program.starts_with("git-") => found_for(
                &place,
                &workspace,
                &program[4..],
                segment.arguments.first().map(String::as_str),
                false,
                check,
            ),
            _ => spelled_meets(&segment.arguments, &place, &workspace, check),
        },
    )
}

fn meets_a_closed_hook(model: &CanonicalCommandV1, cwd: &Path, workspace: &Path) -> bool {
    any_git_command(model, cwd, workspace, &|run| {
        closed_to(run.repository, run.verb)
    })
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
