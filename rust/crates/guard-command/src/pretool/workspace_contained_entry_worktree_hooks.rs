//! Contained entry's hook check for `git worktree add`: the add runs
//! `post-checkout`, so a hook that would run keeps the review the command
//! had without the sandbox. The sandbox is a second wall, never a stand-in.

use std::path::Path;

use crate::pretool::git_local_writes::hooks::CHECKOUT_HOOKS;
use crate::pretool::git_session_probe::Probe;
use crate::pretool::PathContext;
use crate::{CanonicalCommandV1, CommandSegmentV1};

/// Whether an add in `model` keeps its review: a hook would run, or whether
/// one would cannot be established.
pub(super) fn keeps_review(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    if !model.segments.iter().any(adds) {
        return false;
    }
    // Only the plain form, run in the call's own directory, names the
    // repository whose hooks are read here.
    let moved = model
        .segments
        .iter()
        .any(|segment| matches!(segment.executable.as_deref(), Some("cd" | "pushd")));
    moved
        || model.segments.iter().any(|s| adds(s) && !plain(s))
        || !hooks_inert(context, execution_environment)
}

/// The words `worktree add`, as arguments or inside one, such as `sh -c`'s.
fn adds(segment: &CommandSegmentV1) -> bool {
    segment
        .tokens
        .windows(2)
        .any(|pair| pair[0] == "worktree" && pair[1] == "add")
        || segment
            .tokens
            .iter()
            .any(|token| token.contains("worktree add"))
}

fn plain(segment: &CommandSegmentV1) -> bool {
    segment.executable.as_deref() == Some("git")
        && !segment.path_overridden
        && segment.wrapper_chain.is_empty()
        && matches!(segment.arguments.as_slice(), [verb, action, ..]
            if verb == "worktree" && action == "add")
}

fn hooks_inert(
    context: PathContext<'_>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    let Some(probe) = Probe::new("git", &[], context, None, execution_environment) else {
        return false;
    };
    let Some((effective, _)) = probe.config() else {
        return false;
    };
    // A relative hooks directory is also read from the new tree, which the
    // commit being checked out decides and this check does not read.
    let relative = effective.get("core.hookspath").is_some_and(|values| {
        values
            .iter()
            .any(|value| !value.starts_with('~') && !Path::new(value).is_absolute())
    });
    !relative && probe.hooks_inert(CHECKOUT_HOOKS.iter().copied())
}
