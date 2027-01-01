//! Where a routed Git step runs: the working directory folded through its
//! leading `-C` routes, and those routes as a probe must replay them.

use crate::{CanonicalCommandV1, CommandSegmentV1};

/// The directory the later read runs Git in: the segment's working directory
/// folded through its leading `-C` routes, as Git folds them. `None` when a
/// leading option could send the read somewhere this cannot name, which
/// `--git-dir` and `--work-tree` do.
pub(super) fn read_route(
    later: &CommandSegmentV1,
    context: super::super::PathContext<'_>,
) -> Option<std::path::PathBuf> {
    let mut route = std::path::PathBuf::from(context.cwd?);
    let mut arguments = later.arguments.iter();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "-P" | "--no-pager" | "--no-optional-locks" | "--literal-pathspecs" => {}
            // A relative path joins what came before it; an absolute one
            // replaces it, which `PathBuf::push` already does.
            "-C" => route.push(arguments.next()?),
            "-c" => {
                arguments.next()?;
            }
            _ if argument.starts_with('-') => return None,
            // The subcommand: every later word is its own.
            _ => break,
        }
    }
    std::fs::canonicalize(route).ok()
}

/// The leading `-C <dir>` pairs of a Git segment, in order, as the segment
/// spells them, so a probe folds them against the same working directory Git
/// does. Options that only shape output are dropped; [`read_route`] has
/// already refused any leading option that moves the repository.
pub(super) fn leading_routes(arguments: &[String]) -> Vec<String> {
    let mut routes = Vec::new();
    let mut words = arguments.iter();
    while let Some(argument) = words.next() {
        match argument.as_str() {
            "-C" => match words.next() {
                Some(directory) => {
                    routes.push(argument.clone());
                    routes.push(directory.clone());
                }
                None => break,
            },
            "-c" => {
                words.next();
            }
            _ if argument.starts_with('-') => {}
            _ => break,
        }
    }
    routes
}

/// The directory of `cd <dir>; git fetch origin; git log`, where the `cd`
/// stands on its own line or before a `;`, or a later step does.
///
/// A step after a `;` runs where the command started when the `cd` failed. A
/// `cd` into a verified directory the shell may search does not fail, so every
/// step runs in that directory, as it does behind `&&`. The steps beside the
/// Git ones must be plain readers, so no write is proven against a directory a
/// looser list entered.
///
/// The `cd` must be the first word as written, with no redirect or quoted
/// redirect beside it: `'2>&1' cd app` runs no `cd`, and `cd '2>&1' app` fails.
///
/// Each step is proven before the list runs, so no step may change what a later
/// proof read: a `gh` step can add a remote, so none comes before a Git step,
/// and a pull or merge can check out a link, so only Git steps, which read
/// objects, and steps that open no file come after one.
pub(in crate::pretool) fn entered_on_its_own_line(
    model: &CanonicalCommandV1,
    cd_index: usize,
    context: super::super::PathContext<'_>,
) -> Option<super::super::worktree_add::WorktreeCwdProof> {
    let plain_cd = |text: &str| text.starts_with("cd ") && !text.contains(['<', '>']);
    if cd_index != 0
        || !model
            .segments
            .first()
            .is_some_and(|segment| plain_cd(&segment.text))
        || !model.segments[1..].iter().all(|segment| {
            super::super::segment_proof::cwd_read_executable(segment.executable.as_deref())
        })
    {
        return None;
    }
    let cwd = super::super::segment_proof::sequenced_list_cwd_context(model, context)?;
    // The later steps name their paths from the entered directory.
    let entered = super::super::PathContext {
        cwd: Some(cwd.as_str()),
        ..context
    };
    (super::super::safe_reads::entered_directory::enterable_directory(&cwd)
        && later_proofs_hold(&model.segments[1..], entered))
    .then_some(super::super::worktree_add::WorktreeCwdProof { cd_index, cwd })
}

/// Whether no step changes what the proof of a later one read.
fn later_proofs_hold(
    segments: &[CommandSegmentV1],
    context: super::super::PathContext<'_>,
) -> bool {
    let mut listed_service = false;
    let mut rewrote = false;
    segments.iter().all(|segment| {
        let name = segment.executable.as_deref().unwrap_or_default();
        if name == "git" {
            let stripped = super::super::segment_proof::without_stderr_merge(segment);
            rewrote |= super::parse(stripped.as_ref().unwrap_or(segment), context)
                .is_some_and(|(_, operation)| operation.upstream.is_some());
            return !listed_service && (!rewrote || !opens_a_file_in_the_shell(segment));
        }
        listed_service |= name == "gh";
        !rewrote || (opens_no_file(segment) && !opens_a_file_in_the_shell(segment))
    })
}

/// A step that prints its own words, or filters the output piped into it.
pub(super) fn opens_no_file(segment: &CommandSegmentV1) -> bool {
    matches!(
        segment.executable.as_deref(),
        Some("echo" | "printf" | "pwd")
    ) || super::super::segment_proof::stdin_filter_segment(segment)
}

/// Whether the shell may open a file for a step that names none itself:
/// `echo "$(cat notes)"` prints the file, and `tail -1 < notes` reads it. In
/// single quotes both are text, and a `<` is text in double quotes too.
pub(super) fn opens_a_file_in_the_shell(segment: &CommandSegmentV1) -> bool {
    let mut characters = segment.text.chars().peekable();
    let (mut single, mut double) = (false, false);
    while let Some(c) = characters.next() {
        match c {
            '\'' if single => single = false,
            _ if single => {}
            '\\' => {
                characters.next();
            }
            '\'' if !double => single = true,
            '"' => double = !double,
            '`' => return true,
            '<' if !double => return true,
            // `$'...'` has escapes of its own, which this walk does not read.
            '$' if characters.peek() == Some(&'(')
                || (!double && characters.peek() == Some(&'\'')) =>
            {
                return true;
            }
            _ => {}
        }
    }
    single || double
}
