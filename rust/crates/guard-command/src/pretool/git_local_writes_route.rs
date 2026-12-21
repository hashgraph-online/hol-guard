//! Where the steps of a local Git write chain run.
//!
//! A chain proves its writes in one directory: the shell's own, the one a
//! leading `cd` enters, or the one every Git step names with a leading
//! `git -C <dir>`. Git enters that directory before it reads any
//! configuration, so `git -C <dir> commit` is judged as `cd <dir> && git
//! commit`: the directory must pass the same proof as the `cd` target, and
//! must also be a repository the Git read route proof accepts (the workspace,
//! a registered worktree of it, or a repository with its own `.git` directory
//! below home). The proofs then see each Git step without its `-C <dir>`
//! pair, run from that directory. In a chain that also has a `cd`, names two
//! directories, or has a Git step without `-C`, a write behind `-C` keeps the
//! review.
//!
//! A `;` or `||` after a verified `cd` chain runs what follows whether or not
//! the `cd` succeeded, so the steps after it may run in either directory.
//! Those steps must be reads proven in both.
//!
//! A Git step may also name the commit author with leading
//! `-c user.name=<v>` and `-c user.email=<v>` pairs. Those two settings only
//! label the commit and cannot start a program, so the proofs see the step
//! without them. Every other `-c` setting keeps the step as written, and so
//! its review.

use super::super::directory_targets;
use super::super::worktree_add::{separator_between, verified_worktree_cwd_context};
use crate::{CanonicalCommandV1, CommandSegmentV1};

pub(super) enum Route {
    /// Every step runs in the shell's directory.
    Here,
    /// The `cd` at `index` enters `cwd`. Steps from `either` on may also run
    /// in the shell's directory.
    Cd {
        index: usize,
        cwd: String,
        either: Option<usize>,
    },
    /// Every Git step enters `cwd` with `-C`; `model` drops those pairs.
    Chdir {
        cwd: String,
        model: Box<CanonicalCommandV1>,
    },
}

impl Route {
    pub(super) fn cwd(&self) -> Option<&str> {
        match self {
            Route::Here => None,
            Route::Cd { cwd, .. } | Route::Chdir { cwd, .. } => Some(cwd.as_str()),
        }
    }

    /// The command the proofs read: without the `-C <dir>` pairs.
    pub(super) fn model<'a>(&'a self, original: &'a CanonicalCommandV1) -> &'a CanonicalCommandV1 {
        match self {
            Route::Chdir { model, .. } => model.as_ref(),
            _ => original,
        }
    }

    pub(super) fn cd_index(&self) -> Option<usize> {
        match self {
            Route::Cd { index, .. } => Some(*index),
            _ => None,
        }
    }

    /// Whether the step at `index` may run in the shell's directory or in
    /// the one the `cd` entered.
    pub(super) fn either(&self, index: usize) -> bool {
        matches!(self, Route::Cd { either: Some(split), .. } if index >= *split)
    }

    /// Whether the step at `index` only removes links in the root of the
    /// linked worktree the command's leading `cd` enters (see `sibling`).
    pub(super) fn unlinks(
        &self,
        model: &CanonicalCommandV1,
        index: usize,
        shell: super::super::PathContext<'_>,
    ) -> bool {
        matches!(
            self,
            Route::Cd {
                index: 0,
                either: None,
                ..
            }
        ) && directory_targets::sibling::entered_link_removal(model, index, shell)
    }

    /// Whether only the Git steps run in the route's directory.
    pub(super) fn chdir(&self) -> bool {
        matches!(self, Route::Chdir { .. })
    }
}

pub(super) fn route(
    model: &CanonicalCommandV1,
    context: super::super::PathContext<'_>,
) -> Option<Route> {
    let chdir = model
        .segments
        .iter()
        .any(|segment| leading_chdir(segment).is_some());
    let cd = model
        .segments
        .iter()
        .position(|segment| segment.executable.as_deref() == Some("cd"));
    // A chain that `-C` cannot route keeps the plain proofs, which refuse a
    // write behind `-C` and judge a read by its own route.
    match cd {
        Some(index) => cd_route(model, index, context),
        None if chdir => Some(chdir_route(model, context).unwrap_or(Route::Here)),
        None => Some(Route::Here),
    }
}

/// The directory `git -C <dir> ...` names as its first option.
fn leading_chdir(segment: &CommandSegmentV1) -> Option<&str> {
    match segment.arguments.as_slice() {
        [flag, directory, ..] if flag == "-C" && segment.executable.as_deref() == Some("git") => {
            Some(directory.as_str())
        }
        _ => None,
    }
}

fn cd_route(
    model: &CanonicalCommandV1,
    index: usize,
    context: super::super::PathContext<'_>,
) -> Option<Route> {
    if let Some(proof) = verified_worktree_cwd_context(model, index, context) {
        return Some(Route::Cd {
            index: proof.cd_index,
            cwd: proof.cwd,
            either: None,
        });
    }
    let separator = |right: usize| {
        separator_between(model, right - 1, right).map(|separator| separator.trim().to_owned())
    };
    let count = model.segments.len();
    let split = (index + 1..count)
        .find(|right| matches!(separator(*right).as_deref(), Some(";" | "||")))?;
    if !(split..count)
        .all(|right| matches!(separator(right).as_deref(), Some("&&" | "|" | ";" | "||")))
        || model.segments[split..]
            .iter()
            .any(|segment| segment.executable.as_deref() == Some("cd"))
    {
        return None;
    }
    // Up to the `;` or `||` every step runs only after the `cd` succeeded.
    let mut before = model.clone();
    before.segments.truncate(split);
    let proof = verified_worktree_cwd_context(&before, index, context)?;
    Some(Route::Cd {
        index: proof.cd_index,
        cwd: proof.cwd,
        either: Some(split),
    })
}

fn chdir_route(
    model: &CanonicalCommandV1,
    context: super::super::PathContext<'_>,
) -> Option<Route> {
    let mut entered: Option<String> = None;
    let mut rewritten = model.clone();
    for (index, segment) in model.segments.iter().enumerate() {
        if segment.executable.as_deref() != Some("git") {
            continue;
        }
        let target = leading_chdir(segment)?;
        if !directory_targets::drive_targets_quoted(segment)
            || !directory_targets::home_targets_unquoted(segment)
            || !super::super::git_routes::git_route_within_workspace(target, context)
        {
            return None;
        }
        let cwd = directory_targets::verified_cwd_target(target, context)?;
        if *entered.get_or_insert_with(|| cwd.clone()) != cwd {
            return None;
        }
        let offset = segment.tokens.len().checked_sub(segment.arguments.len())?;
        if segment.tokens.get(offset).map(String::as_str) != Some("-C") {
            return None;
        }
        let plain = &mut rewritten.segments[index];
        plain.arguments.drain(..2);
        plain.tokens.drain(offset..offset + 2);
    }
    Some(Route::Chdir {
        cwd: entered?,
        model: Box::new(rewritten),
    })
}

/// `model` without the leading `-c user.name=<v>` and `-c user.email=<v>`
/// pairs of its Git steps, or `None` when no step has one. A leading
/// `-C <dir>` pair stays where it is; the scan stops at the first other word.
///
/// A `-c commit.gpgsign=<v>` pair in front of `commit` goes too, and the
/// second value says whether one asked to sign. Git reads that setting only
/// to decide whether this commit signs, the choice `-S` makes, so the proof
/// treats the commit as signing and checks the signing program as it does for
/// `-S`. A `false` value drops out as well: the proof then signs whenever the
/// configuration does, which can only ask more. In front of any other
/// subcommand the pair stays, so a merge or rebase keeps its own refusal.
pub(super) fn without_identity(model: &CanonicalCommandV1) -> (Option<CanonicalCommandV1>, bool) {
    let mut rewritten = model.clone();
    let mut removed = false;
    let mut signs = false;
    for segment in &mut rewritten.segments {
        if segment.executable.as_deref() != Some("git") {
            continue;
        }
        let Some(offset) = segment.tokens.len().checked_sub(segment.arguments.len()) else {
            continue;
        };
        let committing = subcommand(&segment.arguments) == Some("commit");
        let mut index = 0;
        while let [flag, value, ..] = &segment.arguments[index..] {
            let signing = (flag == "-c" && committing)
                .then(|| signing_setting(value))
                .flatten();
            let identity = flag == "-c" && super::forms::names_the_author(value);
            let aligned = segment.tokens.get(offset + index) == Some(flag)
                && segment.tokens.get(offset + index + 1) == Some(value);
            if (identity || signing.is_some()) && aligned {
                signs |= signing == Some(true);
                segment.arguments.drain(index..index + 2);
                segment.tokens.drain(offset + index..offset + index + 2);
                removed = true;
            } else if flag == "-C" {
                index += 2;
            } else {
                break;
            }
        }
    }
    (removed.then_some(rewritten), signs)
}

/// The first word after the leading `-c <setting>` and `-C <dir>` pairs.
fn subcommand(arguments: &[String]) -> Option<&str> {
    let mut words = arguments.iter().map(String::as_str);
    loop {
        match words.next()? {
            "-c" | "-C" => {
                words.next()?;
            }
            word => return Some(word),
        }
    }
}

/// `Some(signs)` for a `commit.gpgsign=<value>` setting, any spelling of the
/// key. A value Git does not read as off counts as signing.
fn signing_setting(setting: &str) -> Option<bool> {
    let (key, value) = setting.split_once('=')?;
    key.eq_ignore_ascii_case("commit.gpgsign")
        .then(|| !super::super::git_remote_ops::pull::disabled(value))
}

#[cfg(test)]
#[path = "git_local_writes_route_tests.rs"]
mod tests;
