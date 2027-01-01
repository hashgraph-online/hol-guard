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
//! The walk keeps the directories the shell can be in, apart for a list that
//! succeeded so far and one that did not (see `reach`). In
//! `cd <a> && cat x; cd <b> && cat y` the second read runs in `<b>` or not at
//! all, so `y` need not exist beside `x`.
//!
//! The Git floor and the helper probe follow fewer lists than that, so a Git
//! read is still proved in every directory any `cd` could have left behind.

use super::{
    changes_directory, exact_model, exact_model_within, forks, leading_cd_target, plain_segment,
    separators, unfollowed_directory_change, MAX_SEGMENTS,
};
use crate::pretool::directory_targets::logical_climb::climbs_through_a_link;
use crate::pretool::segment_proof::{
    cwd_read_executable, exact_safe_segment_with_context, makes_absolute_folders,
};
use crate::pretool::{executable_basename, PathContext};
use crate::{CanonicalCommandV1, CommandSegmentV1};

#[path = "command_sequences_cd_reach.rs"]
mod reach;
use reach::Reach;

/// Bound the directory-state set independently of the segment count: a
/// relative `cd` can add a target for each previously possible directory.
const MAX_POSSIBLE_DIRECTORIES: usize = 12;

/// Bound the proofs of one walk, each a step in one directory.
const MAX_PROOFS: usize = 256;

/// Whether every later directory change goes where its text says.
pub(super) fn cds_can_be_followed(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    exact_model(model)
        && !model.segments[1..].iter().any(unfollowed_directory_change)
        && !climbs_through_a_link(model, context)
}

pub(in crate::pretool) fn read_only_cd_walk(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    let Some(start) = context.cwd else {
        return false;
    };
    let runs_git = (0..model.segments.len()).any(|index| git_step(model, index));
    // The Git floor splits only a short list at its later `cd`s.
    if !(exact_model(model) || (!runs_git && exact_model_within(model, MAX_SEGMENTS))) {
        return false;
    }
    let Some(separators) = separators(model) else {
        return false;
    };
    // A pipeline stage runs in the directory the shell is in, so it is proved
    // like any other read. A failure branch may only print, as in
    // `|| echo none`; in particular, do not widen the existing failed-cd
    // fallback decision.
    if !separators
        .iter()
        .enumerate()
        .all(|(index, separator)| match separator.as_str() {
            "&&" | ";" | "|" => true,
            "||" => !runs_git && prints_only(&model.segments[index + 1]),
            _ => false,
        })
    {
        return false;
    }
    if climbs_through_a_link(model, context)
        || crate::pretool::git_helper_context::leaves_a_helper_unprobed(model, context)
    {
        return false;
    }
    let mut reach = Reach::from(start);
    // Every directory a `cd` could have left behind, for the Git reads.
    let mut possible = vec![start.to_owned()];
    // `cd <a> || echo none` never prints when nothing stops the `cd`. The
    // step is still read, in the folder the list started in.
    let unreached = possible.clone();
    let mut changes = 0usize;
    let mut proofs = 0usize;
    for (index, segment) in model.segments.iter().enumerate() {
        if let Some(separator) = index.checked_sub(1).map(|at| separators[at].as_str()) {
            reach.join(separator);
        }
        if !changes_directory(segment) {
            let directories = if git_step(model, index) {
                &possible
            } else if reach.here().is_empty() {
                &unreached
            } else {
                reach.here()
            };
            proofs += directories.len();
            let proved = proofs <= MAX_PROOFS
                && directories.iter().all(|cwd| {
                    let there = PathContext {
                        cwd: Some(cwd),
                        ..context
                    };
                    read_step(model, segment, allow_git_helper_context, there)
                });
            if !proved {
                return false;
            }
            reach.read();
            continue;
        }
        // A `cd` that is a stage of a pipeline moves only that stage.
        let piped = |at: usize| separators.get(at).is_some_and(|joined| joined == "|");
        if piped(index) || index.checked_sub(1).is_some_and(piped) {
            return false;
        }
        // `pushd`, `popd` and a step with no known program move in ways the
        // walk does not model. `cd -` goes back to `$OLDPWD`, not to a folder
        // named `-`. `! cd <dir>` succeeds when the `cd` failed.
        if segment.executable.as_deref() != Some("cd")
            || !spells_cd_first(segment)
            || (index == 0 && !leads_the_text(model))
            || segment
                .arguments
                .iter()
                .any(|argument| argument.starts_with('-'))
        {
            return false;
        }
        let mut step = model.clone();
        step.segments = vec![segment.clone()];
        let target = |cwd: &String| {
            let from = PathContext {
                cwd: Some(cwd),
                ..context
            };
            leading_cd_target(&step, from)
        };
        if runs_git {
            let Some(entered) = possible.iter().map(target).collect::<Option<Vec<_>>>() else {
                return false;
            };
            reach::add(&mut possible, entered);
        }
        let Some(entered) = reach.here().iter().map(target).collect::<Option<Vec<_>>>() else {
            return false;
        };
        reach.enter(entered);
        if possible.len().max(reach.len()) > MAX_POSSIBLE_DIRECTORIES {
            return false;
        }
        changes += 1;
    }
    // A chain with one `cd` is the leading-`cd` proofs' own shape.
    changes >= 2
}

/// Whether the step starts with `cd` itself, however it is quoted, and not
/// with a word such as `!` before it.
fn spells_cd_first(segment: &CommandSegmentV1) -> bool {
    segment
        .text
        .split_whitespace()
        .next()
        .is_some_and(|word| word.replace(['\'', '"', '\\'], "") == "cd")
}

/// Whether nothing stands before the first step, such as the `!` that turns
/// its result around.
fn leads_the_text(model: &CanonicalCommandV1) -> bool {
    model.segments.first().is_some_and(|first| {
        model
            .normalized_text
            .chars()
            .take(first.span.start)
            .all(char::is_whitespace)
    })
}

/// A step that runs Git, itself or through `xargs`.
fn git_step(model: &CanonicalCommandV1, index: usize) -> bool {
    let segment = &model.segments[index];
    segment
        .executable
        .as_deref()
        .is_some_and(|name| executable_basename(name) == "git")
        || crate::pretool::fanout_reads::git_xargs_child(model, index).is_some()
}

fn prints_only(segment: &CommandSegmentV1) -> bool {
    matches!(
        segment.executable.as_deref(),
        Some("echo" | "printf" | "true" | ":")
    )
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
            || online_read(segment)
            || crate::pretool::version_probes::lone_probe_segment(segment))
        && executable.is_some_and(|name| name != "gh" || selects_repository(segment))
        && exact_safe_segment_with_context(model, segment, allow_git_helper_context, context)
}

/// A client whose own segment proof admits only reads of a server or registry,
/// and `yq` beside `jq`. The name admits nothing: that proof still judges every
/// argument in each directory the step can run in. `curl` can also save what
/// it fetched, and a write proof treats the working directory as the
/// workspace, so here it may only print or discard.
fn online_read(segment: &CommandSegmentV1) -> bool {
    match segment.executable.as_deref() {
        Some("kubectl" | "npm" | "pnpm" | "yq") => true,
        Some("curl") => segment
            .arguments
            .iter()
            .enumerate()
            .filter(|(_, argument)| names_an_output_file(argument))
            .all(|(index, _)| {
                segment
                    .arguments
                    .get(index + 1)
                    .is_some_and(|target| target == "/dev/null")
            }),
        _ => false,
    }
}

/// Whether a `curl` option saves the body or the headers: `-o`, `-O` or `-D`,
/// alone or in a cluster, and every long spelling or abbreviation of them.
fn names_an_output_file(argument: &str) -> bool {
    if let Some(long) = argument.strip_prefix("--") {
        return [
            "o", "remote", "dump", "create", "etag", "cookie", "trace", "stderr", "hsts", "alt",
        ]
        .iter()
        .any(|prefix| long.starts_with(prefix));
    }
    argument.starts_with('-') && argument.contains(['o', 'O', 'D', 'J', 'c'])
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
    if !exact_model(model) || climbs_through_a_link(model, context) {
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
