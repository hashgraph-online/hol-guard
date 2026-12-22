//! A `cd <dir>` partway through a list, such as the one in `gh auth switch
//! -u example-user && cd /work/app && gh pr create ...`.
//!
//! A leading `cd` is covered by [`super::leading_cd_segment`]. One later in
//! the list changes nothing either: it names a directory the read screens
//! accept and stops. What it does change is the directory every step after it
//! runs in, so a proof Guard made in the directory the command started in no
//! longer holds for those steps. The `cd` is therefore covered only when each
//! step after it is covered by a permission the user enabled, which judges
//! the program and not the directory, or is a bounded `head`, `tail` or `wc`
//! of the previous stage's output named by an absolute path.

use crate::{CanonicalCommandV1, CommandSegmentV1};

/// The indexes of the `cd` steps after the first whose following steps the
/// user's permissions cover.
pub(crate) fn entered_mid_chain(
    model: &CanonicalCommandV1,
    context: super::PathContext<'_>,
    environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    permitted: &dyn Fn(usize) -> bool,
) -> Vec<usize> {
    if model.confidence != "exact" || model.path_overridden || !model.wrapper_chain.is_empty() {
        return Vec::new();
    }
    let segments = &model.segments;
    let mut entered: Vec<usize> = Vec::new();
    // Walk from the end so a later `cd` this covers counts for an earlier one.
    for index in (1..segments.len()).rev() {
        let segment = &segments[index];
        if segment.executable.as_deref() != Some("cd")
            || segments[..index].iter().any(creates_checkout)
            || super::shell_arithmetic::arithmetic_assigns(&segment.text)
            || !target_resolves_here(segments, index)
            || super::segment_proof::verified_cd_step_target(segment, context).is_none()
        {
            continue;
        }
        let rest_covered = (index + 1..segments.len()).all(|later| {
            permitted(later)
                || entered.contains(&later)
                || (segments[later].pipeline_index > 0
                    && absolute_program(&segments[later])
                    && super::worktree_add::stdin_stage(&segments[later], context, environment))
        });
        if rest_covered {
            entered.push(index);
        }
    }
    entered
}

/// A stage named by an absolute path runs the same program in any directory.
/// A bare `head` was checked against the directory the command started in;
/// when the inherited `PATH` holds a relative entry, the shell may find
/// another `head` in the directory the `cd` entered.
fn absolute_program(segment: &CommandSegmentV1) -> bool {
    segment
        .executable
        .as_deref()
        .is_some_and(|program| program.starts_with('/'))
}

/// A step that makes a checkout this command then works in. The directory it
/// creates holds whatever the checked-out tree supplies, which no read here
/// has seen, so a `cd` after it is left to [`super::entered_checkouts`], which
/// accepts only the new checkout itself.
fn creates_checkout(segment: &CommandSegmentV1) -> bool {
    let Some(executable) = segment.executable.as_deref() else {
        return false;
    };
    let arguments = &segment.arguments;
    match super::executable_basename(executable) {
        "git" => crate::command_compatibility::git_command_index(arguments)
            .and_then(|index| arguments.get(index))
            .is_some_and(|verb| {
                matches!(verb.as_str(), "worktree" | "clone" | "init" | "submodule")
            }),
        "gh" => arguments.iter().any(|argument| argument == "clone"),
        _ => false,
    }
}

/// A relative target is verified against the directory the command started
/// in, which is still the shell's directory only when no earlier step moved
/// it. An absolute or home target names the same directory either way.
fn target_resolves_here(segments: &[CommandSegmentV1], index: usize) -> bool {
    let absolute = segments[index]
        .arguments
        .first()
        .is_some_and(|target| target.starts_with('/') || target.starts_with("~/"));
    absolute
        || segments[..index].iter().all(|segment| {
            !matches!(
                segment
                    .executable
                    .as_deref()
                    .map(super::executable_basename),
                Some("cd" | "pushd" | "popd")
            )
        })
}
