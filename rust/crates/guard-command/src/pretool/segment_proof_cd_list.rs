//! Reads after a leading `cd` whose separators leave the directory open:
//! `cd <dir>; ls docs; gh pr view 7`.
//!
//! After `cd <dir>;` the rest runs in `<dir>` or, when the `cd` failed, where
//! the command started, so one directory cannot stand for both and
//! [`super::segments_safe_alone`] keeps only the steps that name no path. Here
//! each step is judged in every directory it can run in and is kept when it
//! passes in both. `cd <dir> && <head>; <tail>` keeps its review.
//!
//! Only reads are kept. A write proof takes the working directory for the
//! workspace, so a write after a `cd` stays with the narrower rules that bound
//! it to the session's own workspace.

use super::segments_safe_alone;
use crate::pretool::chain_temporary::only_reads;
use crate::pretool::safe_reads::leading_semicolon_cd;
use crate::pretool::PathContext;
use crate::CanonicalCommandV1;
use std::collections::BTreeSet;

/// The reads after `cd <dir>;` that pass as commands of their own both in
/// `<dir>` and where the command started. Empty for any other shape. The caller covers the
/// `cd` itself and every step that is not returned.
pub(crate) fn reads_safe_after_leading_cd(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
    environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Vec<usize> {
    let part = |part: &CanonicalCommandV1, directory: Option<&str>| -> BTreeSet<usize> {
        let context = PathContext {
            cwd: directory.or(context.cwd),
            ..context
        };
        let offset = model.segments.len() - part.segments.len();
        segments_safe_alone(part, context, environment)
            .into_iter()
            .filter(|index| only_reads(&part.segments[*index]))
            .map(|index| index + offset)
            .collect()
    };
    let Some((directory, rest)) = leading_semicolon_cd(model, context) else {
        return Vec::new();
    };
    let stayed = part(&rest, None);
    let mut entered = part(&rest, Some(&directory));
    entered.retain(|index| stayed.contains(index));
    entered.into_iter().collect()
}
