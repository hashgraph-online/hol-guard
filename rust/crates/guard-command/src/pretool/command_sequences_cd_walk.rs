//! A chain of plain reads that changes directory more than once:
//! `cd <a>/tool; cd <a> && git status --short` or
//! `cd <a>/tool && ls; cd .. && git log --oneline -1`.
//!
//! [`super::nested_cd_proof`] splits such a chain at each `cd` and proves the
//! parts again with every proof, write proofs included. A write proof treats
//! the working directory as the workspace, so that split only follows a `cd`
//! that stays inside the session's folder. This walk proves reads only, so a
//! `cd` into another checkout is as safe as one inside the session's folder.
//!
//! The walk keeps every directory the shell can be in. A `cd` may fail, a
//! `&&` may skip it, so a directory never leaves the set once it is in it. Each later `cd` resolves
//! from every directory in the set, and each read is proved in all of them.
//! Over-counting the directories only adds places a read must be safe in.

use super::{changes_directory, exact_model, forks, leading_cd_target, plain_segment, separators};
use crate::pretool::segment_proof::{
    cwd_read_executable, exact_safe_segment_with_context, makes_absolute_folders,
};
use crate::pretool::{executable_basename, PathContext};
use crate::{CanonicalCommandV1, CommandSegmentV1};

/// Bound the directory-state set independently of the segment count: a
/// relative `cd` can add a target for each previously possible directory.
const MAX_POSSIBLE_DIRECTORIES: usize = 12;

pub(in crate::pretool) fn read_only_cd_walk(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    let Some(start) = context.cwd else {
        return false;
    };
    let Some(separators) = separators(model) else {
        return false;
    };
    // The sibling-checkout cases need only sequential, success-chained and
    // piped reads. A pipeline stage runs in the directory the shell is in, so
    // it is proved like any other read. Leave failure branches to the existing
    // proofs; in particular, do not widen the existing failed-cd fallback
    // decision.
    if !separators
        .iter()
        .all(|separator| matches!(separator.as_str(), "&&" | ";" | "|"))
    {
        return false;
    }
    if crate::pretool::git_helper_context::leaves_a_helper_unprobed(model, context) {
        return false;
    }
    let mut possible = vec![start.to_owned()];
    let mut changes = 0usize;
    for (index, segment) in model.segments.iter().enumerate() {
        if !changes_directory(segment) {
            let proved = possible.iter().all(|cwd| {
                let there = PathContext {
                    cwd: Some(cwd),
                    ..context
                };
                read_step(model, segment, allow_git_helper_context, there)
            });
            if !proved {
                return false;
            }
            continue;
        }
        // A `cd` that is a stage of a pipeline moves only that stage.
        let piped = |at: usize| separators.get(at).is_some_and(|joined| joined == "|");
        if piped(index) || index.checked_sub(1).is_some_and(piped) {
            return false;
        }
        // `pushd`, `popd` and a step with no known program move in ways the
        // walk does not model. `cd -` goes back to `$OLDPWD`, not to a folder
        // named `-`.
        if segment.executable.as_deref() != Some("cd")
            || segment
                .arguments
                .iter()
                .any(|argument| argument.starts_with('-'))
        {
            return false;
        }
        let mut step = model.clone();
        step.segments = vec![segment.clone()];
        let mut entered = Vec::with_capacity(possible.len());
        for cwd in &possible {
            let from = PathContext {
                cwd: Some(cwd),
                ..context
            };
            let Some(target) = leading_cd_target(&step, from) else {
                return false;
            };
            entered.push(target);
        }
        for target in entered {
            if !possible.contains(&target) {
                if possible.len() >= MAX_POSSIBLE_DIRECTORIES {
                    return false;
                }
                possible.push(target);
            }
        }
        changes += 1;
    }
    // A chain with one `cd` is the leading-`cd` proofs' own shape.
    changes >= 2
}

/// A GitHub CLI read names its repository, so the directory it runs in
/// selects nothing and no Git command runs to resolve a remote.
fn selects_repository(segment: &CommandSegmentV1) -> bool {
    segment
        .arguments
        .iter()
        .enumerate()
        .any(|(index, argument)| {
            (matches!(argument.as_str(), "--repo" | "-R")
                && segment
                    .arguments
                    .get(index + 1)
                    .is_some_and(|value| !value.is_empty() && !value.starts_with('-')))
                || argument
                    .strip_prefix("--repo=")
                    .is_some_and(|value| !value.is_empty())
        })
}

/// `cd <a> && git status && cd <b> && git log -1 && cat README.md`: every
/// run of steps between `cd`s is a read in the one directory it runs in.
/// The Git floor makes the same split and probes each Git read there.
pub(super) fn and_chained_cd_reads(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    and_chained_cds(model, context).is_some_and(|parts| {
        parts.iter().all(|(part, cwd)| {
            let there = PathContext {
                cwd: cwd.as_deref().or(context.cwd),
                ..context
            };
            part.segments
                .iter()
                .all(|segment| read_step(part, segment, allow_git_helper_context, there))
        })
    })
}

/// The same `cd` chain of reads closed by a trailing report such as
/// `; echo "exit=$?"`. The report only echoes a label and the last status,
/// so the steps before it are read as the chain they are.
pub(super) fn and_chained_cd_reads_before_report(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    let reported =
        crate::pretool::contained_wrapper::trailing_report_steps(model, &model.segments, 1);
    if reported == 0 || reported >= model.segments.len() {
        return false;
    }
    let mut head = model.clone();
    head.segments.truncate(model.segments.len() - reported);
    and_chained_cd_reads(&head, allow_git_helper_context, context)
}

/// A plain read a cd sequence may run: no directory change, and a GitHub
/// read names its repository.
fn read_step(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    let executable = segment.executable.as_deref().map(executable_basename);
    plain_segment(segment)
        && !changes_directory(segment)
        && (cwd_read_executable(segment.executable.as_deref())
            || crate::pretool::version_probes::lone_probe_segment(segment))
        && executable.is_some_and(|name| name != "gh" || selects_repository(segment))
        && exact_safe_segment_with_context(model, segment, allow_git_helper_context, context)
}

/// `mkdir -p /tmp/run` before the read that is saved there. A write proof
/// treats the working directory as the workspace, so the folder must also be
/// one the command could make without the `cd`.
fn made_folder_step(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    contexts: [PathContext<'_>; 2],
) -> bool {
    plain_segment(segment)
        && makes_absolute_folders(segment)
        && contexts
            .into_iter()
            .all(|context| exact_safe_segment_with_context(model, segment, false, context))
}

/// `[<steps> &&] cd <a> && <steps> && cd <b> && <steps>`: a chain joined
/// only by `&&` and `|` that changes directory with two or more plain `cd`s,
/// each joined to its neighbours with `&&`. Every step runs only once every
/// step before it succeeded, so each run of steps between `cd`s runs in the
/// directory the `cd`s before it entered, each target resolved from the one
/// before. Returns those runs in order, each with its directory (`None` for
/// the one the command started in) and without the `cd`s; they keep the
/// original text and spans.
pub(in crate::pretool) fn and_chained_cds(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<Vec<(CanonicalCommandV1, Option<String>)>> {
    if !exact_model(model) {
        return None;
    }
    let separators = separators(model)?;
    if !separators
        .iter()
        .all(|separator| matches!(separator.as_str(), "&&" | "|"))
    {
        return None;
    }
    let changes: Vec<usize> = model
        .segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| changes_directory(segment))
        .map(|(index, _)| index)
        .collect();
    if changes.len() < 2 {
        return None;
    }
    let part = |range: std::ops::Range<usize>| {
        let mut part = model.clone();
        part.segments = model.segments[range].to_vec();
        part
    };
    let mut parts = Vec::new();
    let mut cwd: Option<String> = None;
    let mut start = 0;
    for index in changes {
        if separators.get(index).map(String::as_str) != Some("&&")
            || (index > 0 && separators[index - 1] != "&&")
        {
            return None;
        }
        if index > start {
            parts.push((part(start..index), cwd.clone()));
        }
        let from = PathContext {
            cwd: cwd.as_deref().or(context.cwd),
            ..context
        };
        cwd = Some(leading_cd_target(&part(index..index + 1), from)?);
        start = index + 1;
    }
    parts.push((part(start..model.segments.len()), cwd));
    Some(parts)
}

pub(super) fn cd_then_read_sequence(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    let Some(separators) = separators(model) else {
        return false;
    };
    let leading_semicolon = separators.first().map(String::as_str) == Some(";");
    if !(leading_semicolon
        || (separators.first().map(String::as_str) == Some("&&")
            && separators.iter().any(|separator| forks(separator))))
        || !separators
            .iter()
            .all(|separator| matches!(separator.as_str(), "&&" | "|" | ";" | "||"))
    {
        return false;
    }
    let Some(cwd) = leading_cd_target(model, context) else {
        return false;
    };
    let moved = PathContext {
        cwd: Some(&cwd),
        ..context
    };
    // A step after a `;` or `||` runs in the original directory only when
    // the `cd` failed, and a `cd` into a directory the shell can enter does
    // not fail (see `entered_directory`).
    let cd_may_fail = !super::super::entered_directory::enterable_directory(&cwd);
    // The Git floor splits both forms and inspects each Git read in every
    // directory it can run in, and the helper-configuration probe makes the
    // same split, so a Git read that needs helper context keeps it here.
    let mut after_fork = false;
    model.segments[1..]
        .iter()
        .zip(&separators)
        .all(|(segment, separator)| {
            after_fork |= forks(separator);
            (read_step(model, segment, allow_git_helper_context, moved)
                || made_folder_step(model, segment, [moved, context]))
                && (!after_fork
                    || !cd_may_fail
                    || exact_safe_segment_with_context(
                        model,
                        segment,
                        allow_git_helper_context,
                        context,
                    ))
        })
}
