//! Exact command sequences joined with `;` or `||` that the single-chain
//! proofs do not cover.
//!
//! * `cd <dir> && ls src; ls tests`: the shell groups this as
//!   `(cd <dir> && ls src); ls tests`. Segments chained to the `cd` with
//!   `&&` or `|` run only in the new directory; every segment after the
//!   first `;` or `||` runs there when the `cd` succeeded and in the
//!   original directory when it failed, so each is proven against both.
//!   `cd <dir> && ls src || echo none && ls tests` splits the same way: a
//!   failed `cd` runs the `||` alternative and everything after it in the
//!   original directory. Git reads follow the same split in the Git
//!   execution-context floor.
//! * `cd <dir>; ls src`: nothing is chained to the `cd`, so every later
//!   segment runs in `<dir>` when the `cd` succeeded and in the original
//!   directory when it failed. Each is proven against both, and a Git read
//!   that starts a configured helper has its configuration inspected in
//!   both directories by the Git execution-context floor and the
//!   helper-configuration probe.
//! * `touch <f> && echo ok || echo fail; rm -f <f>`: a write probe that
//!   creates one new file and removes it again. The file must not exist
//!   before the command runs, so the trailing `rm` can only remove what the
//!   same command created.

use crate::pretool::segment_proof::{cwd_read_executable, exact_safe_segment_with_context};
use crate::pretool::{executable_basename, sensitive_command, PathContext};
use crate::{CanonicalCommandV1, CommandSegmentV1};

#[path = "command_sequences_cd_walk.rs"]
mod cd_walk;

// The flat proof after one leading `cd` checks each step once where it runs,
// so only the parser bounds its length; an unrolled `for` loop easily passes
// a dozen steps.
const MAX_SEGMENTS: usize = crate::MAX_COMMAND_SEGMENTS;

// The proofs that split a chain at a later `cd` prove each part again as a
// whole command, in every directory it can start in. That work grows fast
// with the length of the chain, so they keep a short bound.
const MAX_NESTED_SEGMENTS: usize = 12;

fn separators(model: &CanonicalCommandV1) -> Option<Vec<String>> {
    model
        .segments
        .windows(2)
        .map(|pair| {
            // Parser spans count Unicode characters, not UTF-8 byte offsets.
            let length = pair[1].span.start.checked_sub(pair[0].span.end)?;
            let separator: String = model
                .normalized_text
                .chars()
                .skip(pair[0].span.end)
                .take(length)
                .collect();
            Some(separator.trim().to_owned())
        })
        .collect()
}

/// A separator after which a segment can run whether or not the leading
/// `cd` succeeded.
fn forks(separator: &str) -> bool {
    matches!(separator, ";" | "||")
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

fn plain_segment(segment: &CommandSegmentV1) -> bool {
    segment.environment_names.is_empty()
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
}

fn exact_model_within(model: &CanonicalCommandV1, max: usize) -> bool {
    model.confidence == "exact"
        && !model.path_overridden
        && model.wrapper_chain.is_empty()
        && (2..=max).contains(&model.segments.len())
}

/// A chain with a later directory change is split at it and each part proved
/// again, so it keeps the short bound; a flat chain is read once.
fn exact_model(model: &CanonicalCommandV1) -> bool {
    let later_cd = model
        .segments
        .get(1..)
        .is_some_and(|rest| rest.iter().any(changes_directory));
    exact_model_within(
        model,
        if later_cd {
            MAX_NESTED_SEGMENTS
        } else {
            MAX_SEGMENTS
        },
    )
}

pub(in crate::pretool) fn exact_safe_sequence(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    exact_model(model)
        && (cd_then_read_sequence(model, allow_git_helper_context, context)
            || and_chained_cd_reads(model, allow_git_helper_context, context)
            || and_chained_cd_reads_before_report(model, allow_git_helper_context, context)
            || cd_walk::read_only_cd_walk(model, allow_git_helper_context, context)
            || created_file_probe(model, context))
}

/// `cd <a> && git status && cd <b> && git log -1 && cat README.md`: every
/// run of steps between `cd`s is a read in the one directory it runs in.
/// The Git floor makes the same split and probes each Git read there.
fn and_chained_cd_reads(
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
fn and_chained_cd_reads_before_report(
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

/// The verified directory a leading plain `cd <dir>` moves to.
fn leading_cd_target(model: &CanonicalCommandV1, context: PathContext<'_>) -> Option<String> {
    let first = model.segments.first()?;
    if first.executable.as_deref() != Some("cd")
        || !plain_segment(first)
        || first.pipeline_index != 0
        || sensitive_command(&first.text)
        || !crate::pretool::directory_targets::drive_targets_quoted(first)
        || !crate::pretool::directory_targets::home_targets_unquoted(first)
    {
        return None;
    }
    let [target] = first.arguments.as_slice() else {
        return None;
    };
    // Every caller judges reads only: the read sequences below, and the Git
    // floor and helper probe, which inspect each read where it runs. A plain
    // climb such as `cd ../app; git status` is proved for them.
    crate::pretool::directory_targets::quoted_brackets::verified_segment_cwd_target(
        first, target, context,
    )
    .or_else(|| crate::pretool::directory_targets::verified_climb_target(target, context))
    .or_else(|| {
        crate::pretool::directory_targets::notes::verified_note_directory_target(target, context)
    })
}

fn changes_directory(segment: &CommandSegmentV1) -> bool {
    segment
        .executable
        .as_deref()
        .is_none_or(|name| matches!(executable_basename(name), "cd" | "pushd" | "popd"))
}

/// A directory change the nested splits below cannot follow: anything but a
/// plain `cd`. `pushd` and `popd` move through a stack the floor does not
/// model, and a segment with no known executable may change directory too.
fn unfollowed_directory_change(segment: &CommandSegmentV1) -> bool {
    changes_directory(segment) && segment.executable.as_deref() != Some("cd")
}

/// Whether every later `cd` starts a step the nested splits can follow: it
/// comes after a `;` and is followed by `;` or `&&`. Each part is judged by
/// the leading-`cd` rules, which only split at those two separators. A `cd`
/// guarded by `||`, run after `&&`, or piped, can leave a later read in a
/// directory the split never looks at, as in `cd src; cd <dir> || true; git
/// diff`.
fn later_cds_followed(model: &CanonicalCommandV1, separators: &[String]) -> bool {
    model
        .segments
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, segment)| changes_directory(segment))
        .all(|(index, _)| {
            separators.get(index - 1).map(String::as_str) == Some(";")
                && matches!(separators.get(index).map(String::as_str), Some(";" | "&&"))
        })
}

/// `cd <dir>; <rest>` with no other directory change: `<rest>` runs in the
/// returned directory when the `cd` succeeded and in the original directory
/// when it failed. The rest keeps the original text and spans.
pub(in crate::pretool) fn leading_semicolon_cd(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<(String, CanonicalCommandV1)> {
    if model
        .segments
        .get(1..)
        .is_some_and(|rest| rest.iter().any(changes_directory))
    {
        return None;
    }
    leading_semicolon_cd_nested(model, context)
}

/// [`leading_semicolon_cd`] that also accepts a later directory change.
/// Only callers that judge each returned part again with the same
/// directory-aware rules may use it: the part keeps its own `cd`, so a
/// caller that inspects the part's reads in one directory would look in the
/// wrong place.
pub(in crate::pretool) fn leading_semicolon_cd_nested(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<(String, CanonicalCommandV1)> {
    if !exact_model(model) || model.segments[1..].iter().any(unfollowed_directory_change) {
        return None;
    }
    let separators = separators(model)?;
    if separators.first().map(String::as_str) != Some(";")
        || !later_cds_followed(model, &separators)
    {
        return None;
    }
    let cwd = leading_cd_target(model, context)?;
    let mut rest = model.clone();
    rest.segments = model.segments[1..].to_vec();
    Some((cwd, rest))
}

/// `cd <dir> && <head>; <tail>` or `cd <dir> && <head> || <tail>` with the
/// head joined by `&&` or `|` and no other directory change. The shell
/// groups it as `(cd <dir> && <head>); <tail>`: the head runs only in
/// `<dir>`, and the tail runs there after the head or in the original
/// directory when the `cd` failed. Returns the
/// directory, every segment after the `cd`, and the tail on its own; both
/// keep the original text and spans.
pub(in crate::pretool) fn leading_and_cd(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<(String, CanonicalCommandV1, CanonicalCommandV1)> {
    if model
        .segments
        .get(1..)
        .is_some_and(|rest| rest.iter().any(changes_directory))
    {
        return None;
    }
    leading_and_cd_nested(model, context)
}

/// [`leading_and_cd`] that also accepts a later directory change, as in
/// `cd <dir> && <read>; cd .. && git diff`. The same caller rule as
/// [`leading_semicolon_cd_nested`] applies: each part must be judged again
/// with the directory-aware rules, never as reads in one directory.
pub(in crate::pretool) fn leading_and_cd_nested(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<(String, CanonicalCommandV1, CanonicalCommandV1)> {
    if !exact_model(model) || model.segments[1..].iter().any(unfollowed_directory_change) {
        return None;
    }
    let separators = separators(model)?;
    let tail = separators.iter().position(|separator| forks(separator))? + 1;
    if separators.first().map(String::as_str) != Some("&&")
        || !later_cds_followed(model, &separators)
        || !separators[..tail - 1]
            .iter()
            .all(|separator| matches!(separator.as_str(), "&&" | "|"))
    {
        return None;
    }
    let cwd = leading_cd_target(model, context)?;
    let mut rest = model.clone();
    rest.segments = model.segments[1..].to_vec();
    let mut after = model.clone();
    after.segments = model.segments[tail..].to_vec();
    Some((cwd, rest, after))
}

/// `cd <dir> && <read>; cd .. && git diff`: a later plain `cd` in the
/// remainder of a leading `cd`. The remainder is proved again, as a whole
/// command, in every directory it can start in, so the later `cd` is followed
/// by the same leading-`cd` rules. Each part is shorter than the command, so
/// the recursion ends.
pub(in crate::pretool) fn nested_cd_proof(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    if !model.segments.get(1..).is_some_and(|rest| {
        rest.iter()
            .any(|segment| segment.executable.as_deref() == Some("cd"))
    }) {
        return false;
    }
    // A step after the leading `cd` is proved with that directory as its
    // working directory, and a write proof treats the working directory as
    // the workspace. Only a `cd` that stays inside the original directory
    // keeps that workspace inside the session's own, so a climb such as
    // `cd ..; cd . && rm notes.txt` keeps its review.
    let stays_inside = |cwd: &str| {
        context.cwd.is_some_and(|base| {
            let base = std::fs::canonicalize(base);
            let target = std::fs::canonicalize(cwd);
            matches!((base, target), (Ok(base), Ok(target)) if target.starts_with(&base))
        })
    };
    if let Some((cwd, rest)) = leading_semicolon_cd_nested(model, context) {
        if !stays_inside(&cwd) {
            return false;
        }
        let moved = PathContext {
            cwd: Some(&cwd),
            ..context
        };
        return crate::pretool::exact_safe_command_with_context(
            &rest,
            allow_git_helper_context,
            moved,
        ) && crate::pretool::exact_safe_command_with_context(
            &rest,
            allow_git_helper_context,
            context,
        );
    }
    if let Some((cwd, rest, tail)) = leading_and_cd_nested(model, context) {
        if !stays_inside(&cwd) {
            return false;
        }
        let moved = PathContext {
            cwd: Some(&cwd),
            ..context
        };
        return crate::pretool::exact_safe_command_with_context(
            &rest,
            allow_git_helper_context,
            moved,
        ) && crate::pretool::exact_safe_command_with_context(
            &tail,
            allow_git_helper_context,
            context,
        );
    }
    false
}

/// `cd <dir> && <steps>` joined only by `&&` and `|` with no other directory
/// change: every step runs in `<dir>` or not at all. Returns the directory
/// and the steps after the `cd`, which keep the original text and spans.
pub(in crate::pretool) fn leading_and_cd_only(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<(String, CanonicalCommandV1)> {
    if !exact_model(model) || model.segments.len() < 2 {
        return None;
    }
    let separators = separators(model)?;
    if separators.first().map(String::as_str) != Some("&&")
        || !separators
            .iter()
            .all(|separator| matches!(separator.as_str(), "&&" | "|"))
        || model.segments[1..].iter().any(changes_directory)
    {
        return None;
    }
    let cwd = leading_cd_target(model, context)?;
    let mut rest = model.clone();
    rest.segments = model.segments[1..].to_vec();
    Some((cwd, rest))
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

fn cd_then_read_sequence(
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
    let cd_may_fail = !super::entered_directory::enterable_directory(&cwd);
    // The Git floor splits both forms and inspects each Git read in every
    // directory it can run in, and the helper-configuration probe makes the
    // same split, so a Git read that needs helper context keeps it here.
    let mut after_fork = false;
    model.segments[1..]
        .iter()
        .zip(&separators)
        .all(|(segment, separator)| {
            after_fork |= forks(separator);
            read_step(model, segment, allow_git_helper_context, moved)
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

/// The trailing `rm` of a write probe that the native proof accepts: it
/// removes only the file or directory the same command creates, and that path does not
/// exist yet. The compatibility layer does not treat it as a destructive
/// delete.
pub(crate) fn proven_created_file_removal(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    context: PathContext<'_>,
) -> bool {
    segment.executable.as_deref() == Some("rm")
        && model
            .segments
            .last()
            .is_some_and(|last| std::ptr::eq(last, segment))
        && exact_model(model)
        && created_file_probe(model, context)
}

fn created_file_probe(model: &CanonicalCommandV1, context: PathContext<'_>) -> bool {
    let (Some(first), Some(last)) = (model.segments.first(), model.segments.last()) else {
        return false;
    };
    let Some(separators) = separators(model) else {
        return false;
    };
    if last.executable.as_deref() != Some("rm")
        || !model
            .segments
            .iter()
            .all(|segment| plain_segment(segment) && segment.pipeline_index == 0)
        || !separators
            .iter()
            .all(|separator| matches!(separator.as_str(), "&&" | "||" | ";"))
    {
        return false;
    }
    let Some((created, directory)) = created_target(first) else {
        return false;
    };
    let Some(removed) = removed_target(&last.arguments, directory) else {
        return false;
    };
    // The absence proof expands `~` to home; a quoted `~` stays a relative path
    // that may name something that already exists.
    if removed != created
        || sensitive_command(&last.text)
        || !crate::pretool::directory_targets::home_targets_unquoted(first)
        || !crate::pretool::directory_targets::home_targets_unquoted(last)
        || !absent_target(created, context)
    {
        return false;
    }
    let mut creation = model.clone();
    creation.segments = vec![first.clone()];
    exact_safe_segment_with_context(&creation, &creation.segments[0], false, context)
        && model.segments[1..model.segments.len() - 1]
            .iter()
            .all(|segment| {
                matches!(
                    segment.executable.as_deref(),
                    Some("echo" | "printf" | "true")
                ) && exact_safe_segment_with_context(model, segment, false, context)
            })
}

/// The path a `touch` or `mkdir` segment creates, and whether it is a
/// directory. A directory path must name only new components: `mkdir -p`
/// creates every missing parent, so `new/../kept` would make `kept` look absent.
fn created_target(segment: &CommandSegmentV1) -> Option<(&String, bool)> {
    let arguments = segment.arguments.as_slice();
    match segment.executable.as_deref() {
        Some("touch") => match arguments {
            [target] => Some((target, false)),
            [separator, target] if separator == "--" => Some((target, false)),
            _ => None,
        },
        Some("mkdir") => {
            let target = match arguments {
                [target] => target,
                [flag, target] if matches!(flag.as_str(), "-p" | "--") => target,
                [parents, separator, target] if parents == "-p" && separator == "--" => target,
                _ => return None,
            };
            plain_directory_path(target).then_some((target, true))
        }
        _ => None,
    }
}

/// The path an `rm` segment removes: a file without `-r`, a directory only with it.
fn removed_target(arguments: &[String], directory: bool) -> Option<&String> {
    let recursive = |flag: &str| matches!(flag, "-r" | "-R" | "-rf" | "-fr" | "-Rf" | "-fR");
    match (arguments, directory) {
        ([target], false) => Some(target),
        ([flag, target], false) if matches!(flag.as_str(), "-f" | "--") => Some(target),
        ([force, separator, target], false) if force == "-f" && separator == "--" => Some(target),
        ([flag, target], true) if recursive(flag) => Some(target),
        ([flag, separator, target], true) if recursive(flag) && separator == "--" => Some(target),
        _ => None,
    }
}

fn plain_directory_path(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && !value.contains(['*', '?', '[', ']', '{', '}', '$', '`', '\\', '\n'])
        && std::path::Path::new(value).components().all(|component| {
            matches!(
                component,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
}

fn absent_target(value: &str, context: PathContext<'_>) -> bool {
    let expanded = crate::pretool::read_paths::expand_home_read_path(value, context.home_dir)
        .unwrap_or_else(|| value.to_owned());
    let path = std::path::Path::new(&expanded);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(cwd) = context
        .cwd
        .filter(|cwd| std::path::Path::new(cwd).is_absolute())
    {
        std::path::Path::new(cwd).join(path)
    } else {
        return false;
    };
    std::fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}
