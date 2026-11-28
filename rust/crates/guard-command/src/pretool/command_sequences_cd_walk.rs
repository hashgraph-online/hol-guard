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

use super::{changes_directory, leading_cd_target, read_step, separators};
use crate::pretool::PathContext;
use crate::CanonicalCommandV1;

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
    // The sibling-checkout cases need only sequential and success-chained
    // reads. Leave failure branches and pipelines to the existing proofs;
    // in particular, do not widen the existing failed-cd fallback decision.
    if !separators
        .iter()
        .all(|separator| matches!(separator.as_str(), "&&" | ";"))
    {
        return false;
    }
    let mut possible = vec![start.to_owned()];
    let mut changes = 0usize;
    for segment in &model.segments {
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
