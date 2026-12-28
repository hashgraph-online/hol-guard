//! Root and directory planning for the command list.

use super::groups::Item;
use super::parsing::SAVE_STATUS;
use super::syntax::{enter, entered, is_git, is_reader, list, printed, reader};
use super::{
    files, find, globs, host, npm, package, python_resolved, reader_step, remove, run,
    sibling_root, status, word, Action, Chain, Link, Reading, Step, Token,
};
use std::path::{Path, PathBuf};

/// The sibling repository root the first `cd` or the first absolute entry
/// names, which roots the whole chain there.
pub(super) fn sibling_candidate(
    commands: &[(Link, &[Token])],
    base: &Path,
    home: Option<&str>,
) -> Option<PathBuf> {
    commands.iter().find_map(|(_, tokens)| {
        let words: Vec<&str> = tokens.iter().map(word).collect();
        let target = if words.first() == Some(&"cd") {
            words.get(1)?
        } else {
            words
                .iter()
                .skip(1)
                .find(|path| Path::new(path).is_absolute())?
        };
        let target = entered(base, target)?;
        let directory = if target.is_dir() {
            target
        } else {
            target.parent()?.to_path_buf()
        };
        sibling_root(&directory, home)
    })
}

pub(super) fn within(path: &Path, root: &Path) -> bool {
    path.starts_with(root)
}

/// The canonical directory the Windows planner would root a sandbox in for a
/// session working in `workspace`, if it may root one. A program the sandbox
/// runs there may name this directory by its absolute path.
pub(in crate::pretool) fn admitted_root(workspace: &Path, home: Option<&str>) -> Option<PathBuf> {
    let root = std::fs::canonicalize(workspace).ok()?;
    admissible(&root, home).then_some(root)
}

/// Whether `root` may root a sandbox: a directory that is neither a drive or
/// filesystem root nor the home directory or one of its parents, whose
/// credentials a sandbox rooted there would hand to the run.
pub(super) fn admissible(root: &Path, home: Option<&str>) -> bool {
    if !root.is_dir() || root.parent().is_none() {
        return false;
    }
    let Some(home) = home.and_then(|home| std::fs::canonicalize(home).ok()) else {
        return false;
    };
    !(root == home || home.starts_with(root))
}

/// The directory a step runs in and the one `cd -` returns to.
type Directories = (PathBuf, Option<PathBuf>);

/// Whether a planned step leaves the root's files as they are: a print, a
/// listing, a saved status or a change of directory.
pub(super) fn leaves_root_unchanged(action: &Action) -> bool {
    matches!(
        action,
        Action::Print { .. }
            | Action::PrintStatus { .. }
            | Action::List { .. }
            | Action::SaveStatus
            | Action::Enter { .. }
    )
}

/// `items` as a chain rooted at `root`, for a shell that starts in `session`.
pub(super) fn rooted(
    items: &[Item<'_>],
    (root, session): (&Path, &Path),
    home: Option<&str>,
    reading: Reading,
    need_run: bool,
    globbed: bool,
) -> Option<Chain> {
    if !admissible(root, home) {
        return None;
    }
    let mut current = root.to_path_buf();
    let mut previous: Option<PathBuf> = None;
    let mut steps = Vec::new();
    // Where each step's directory stops counting: the end of the subshell
    // it runs in, or the end of the list.
    let mut scope_ends: Vec<Option<usize>> = Vec::new();
    // Each open group: the directories to put back when a subshell ends and
    // the first step inside it.
    let mut groups: Vec<(Option<Directories>, usize)> = Vec::new();
    let mut runs = 0usize;
    let mut only_echoes = true;
    for item in items {
        let (link, tokens) = match *item {
            Item::Open { subshell } => {
                let saved = subshell.then(|| (current.clone(), previous.clone()));
                groups.push((saved, steps.len()));
                continue;
            }
            Item::Close => {
                let (saved, first) = groups.pop()?;
                if let Some((directory, before)) = saved {
                    current = directory;
                    previous = before;
                    for end in &mut scope_ends[first..] {
                        end.get_or_insert(steps.len());
                    }
                }
                continue;
            }
            Item::Command(link, tokens) => (link, tokens),
        };
        let first = word(tokens.first()?);
        let wide = reading == Reading::Boxed;
        if wide && first != "echo" && status::named(tokens) {
            return None;
        }
        let action = if link == Link::Or {
            match (first, tokens.len()) {
                ("true" | ":", 1) => Action::Print {
                    text: String::new(),
                },
                ("echo", _) => printed(tokens, wide)?,
                _ => return None,
            }
        } else if first == SAVE_STATUS {
            // Only the pre-pass of [`super::parsing::saved_status`] writes this word, and only
            // as a command on its own.
            if tokens.len() != 1 || !groups.is_empty() {
                return None;
            }
            Action::SaveStatus
        } else if first == "cd" {
            // The plan starts at its root, the shell in the session's folder:
            // the first `cd` leaves that one, and `cd -` goes back to it. A step
            // before it ran in the session's folder, not where it was planned,
            // and only what `echo` prints is the same in both. A filter or a
            // `find` that matched nothing is planned as a print too.
            if previous.is_none() && root != session && !only_echoes {
                return None;
            }
            let left = match &previous {
                None => session.to_path_buf(),
                Some(_) => current.clone(),
            };
            let (directory, announce) = enter(tokens, &left, previous.as_deref(), root)?;
            current.clone_from(&directory);
            previous = Some(left);
            Action::Enter {
                directory: python_resolved(&directory, directory.clone()),
                announce,
            }
        } else if is_git(tokens) {
            if reading != Reading::Hosts {
                return None;
            }
            Action::Host(host(tokens, &current, home)?)
        } else if let Some(step) = wide.then(|| files::step(tokens, &current, root)).flatten() {
            runs += 1;
            Action::Files(step)
        } else if first == "echo" {
            printed(tokens, wide)?
        } else if let Some(directory) = (first == "ls")
            .then(|| list(tokens, &current, root))
            .flatten()
        {
            Action::List {
                directory: python_resolved(&directory, directory.clone()),
            }
        } else if first == "rm" {
            runs += 1;
            let (paths, recursive, force) = remove::remove(tokens, &current, root)?;
            Action::Remove {
                paths,
                recursive,
                force,
            }
        } else if let Some(action) = (first == "find")
            .then(|| {
                // The walk is read now, so an earlier step that can change the
                // root could change what it reaches.
                steps
                    .iter()
                    .all(|step: &Step| leaves_root_unchanged(&step.action))
                    .then(|| find::find_removal(tokens, &current, root))
                    .flatten()
            })
            .flatten()
        {
            runs += 1;
            action
        } else if let Some(run) = reader_step::starts_reader(first)
            .then(|| reader_step::reader(tokens, &current, root))
            .flatten()
        {
            runs += 1;
            Action::Run(run)
        } else if is_reader(tokens) {
            if reading != Reading::Hosts {
                return None;
            }
            Action::Host(reader(tokens, &current)?)
        } else if let Some(action) = package::filtered_run(tokens, &current, root).or_else(|| {
            // An earlier step that can change the root could write the
            // manifest npm reads, so the failure is planned only when every
            // step before it leaves the root as it is.
            steps
                .iter()
                .all(|step: &Step| leaves_root_unchanged(&step.action))
                .then(|| npm::npm_without_manifest(tokens, &current, root))
                .flatten()
        }) {
            runs += 1;
            action
        } else {
            runs += 1;
            Action::Run(run(tokens, &current, root, home, wide)?)
        };
        if globbed && !globs::patterns_match_nothing(tokens, &action, &steps, &current) {
            return None;
        }
        only_echoes &= first == "echo";
        steps.push(Step { link, action });
        scope_ends.push(None);
    }
    let scope_ends: Vec<usize> = scope_ends
        .into_iter()
        .map(|end| end.unwrap_or(steps.len()))
        .collect();
    ((runs > 0 || !need_run) && directories_follow_the_plan(&steps, &scope_ends)).then(|| Chain {
        root: python_resolved(root, root.to_path_buf()),
        steps,
    })
}

/// Whether every step starts in the directory it was planned in.
///
/// The plan moves through every `cd`, as the shell does when each step
/// succeeds. A `cd` after `&&` is left out when an earlier step failed, and
/// so is every `&&` step after it; a step joined by `;` would then run in a
/// directory the plan did not give it. A `cd` is harmless when no such step
/// follows before its subshell ends and puts the directory back.
pub(super) fn directories_follow_the_plan(steps: &[Step], scope_ends: &[usize]) -> bool {
    let mut ran = false;
    for (index, step) in steps.iter().enumerate() {
        match step.action {
            Action::Enter { .. } => {
                let runs_anyway = steps[index + 1..scope_ends[index]]
                    .iter()
                    .any(|later| later.link == Link::Then);
                if ran && step.link == Link::And && runs_anyway {
                    return false;
                }
            }
            _ => ran = true,
        }
    }
    true
}

