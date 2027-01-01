//! How the Git floor judges a command in parts, and whether a user's
//! explicit allow answers every part.

use super::{
    after_git_read_prefix, allowable_review, proven_reads, requires_review, AllowableReview,
    CanonicalCommandV1, Instant,
};

/// Whose allow answers the questions this floor leaves open.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::pretool) enum AllowNeeded {
    /// Every Git read was proven helper-free, so covering the whole command
    /// is enough, by permission or by Guard's own proof of a step.
    Coverage,
    /// A read's configuration was never read. Only a permission the user
    /// turned on for that read answers this; Guard's proof that the command
    /// reads says nothing about the helpers the repository configures.
    OwnPermission,
}

/// The allow that answers every question this floor leaves open for the
/// command, or `None` when no allow does.
///
/// A command the floor judges in parts -- after a proven read prefix, or at a
/// leading `cd` whose remainder runs in that directory, the original one or
/// either -- is answered part by part, each in the directory it runs in. A
/// part's unsettled steps index the part rather than the command, so they are
/// settled against the part: `cd <dir> && git fetch; git log` asks whether
/// the fetch leaves the log's configuration alone in `<dir>`, and whether the
/// log alone is answered where it runs when the `cd` failed. A part whose
/// review has any cause an allow does not answer keeps the whole review.
pub(in crate::pretool) fn allow_answers(
    model: &CanonicalCommandV1,
    context: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<AllowNeeded> {
    if let Some(split) = split(model, context, deadline, execution_environment) {
        let parts = split.parts.iter().map(|(part, cwd)| {
            let part_context = super::super::PathContext {
                cwd: cwd.as_deref().or(context.cwd),
                ..context
            };
            if requires_review(part, part_context, deadline, execution_environment) {
                allow_answers(part, part_context, deadline, execution_environment)
            } else {
                Some(AllowNeeded::Coverage)
            }
        });
        return parts
            .collect::<Option<Vec<_>>>()
            .map(|needed| needed.into_iter().max().unwrap_or(AllowNeeded::Coverage));
    }
    let (steps, needed) = match allowable_review(model, context, deadline, execution_environment) {
        AllowableReview::None => return None,
        AllowableReview::EarlierSteps(steps) => (steps, AllowNeeded::Coverage),
        AllowableReview::UnansweredProbe(steps) => (steps, AllowNeeded::OwnPermission),
    };
    super::super::git_read_after_allow::allow_settles_read_order(
        model,
        &steps,
        context,
        deadline,
        execution_environment,
    )
    .then_some(needed)
}

/// The parts the floor judges a command in, each with the directory it runs
/// in (`None` for the one the command started in).
pub(super) struct Split {
    pub(super) parts: Vec<(CanonicalCommandV1, Option<String>)>,
    /// `cd <dir> && <head>; <tail>`: the second part is the tail, which runs
    /// after the head in `<dir>` or alone where the command started.
    pub(super) reported_tail: bool,
}

impl Split {
    fn whole(parts: Vec<(CanonicalCommandV1, Option<String>)>) -> Self {
        Self {
            parts,
            reported_tail: false,
        }
    }
}

/// How the floor splits `model`, or `None` when it judges the command whole.
pub(super) fn split(
    model: &CanonicalCommandV1,
    context: super::super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<Split> {
    // A proven read prefix holds no Git segment and changes nothing a later
    // read depends on, so the floor judges the command from its `cd` onward.
    if let Some(rest) = super::super::segment_proof::after_read_prefix(model, context) {
        return Some(Split::whole(vec![(rest, None)]));
    }
    if let Some(rest) = after_git_read_prefix(model, context, deadline, execution_environment) {
        return Some(Split::whole(vec![(rest, None)]));
    }
    // After `cd <dir>;` the rest runs in either directory, so each Git read
    // must be helper-free in both. Every part is judged again by the whole
    // floor, so a later `cd` inside a part splits that part in turn:
    // `cd <dir> && <read>; cd .. && git diff` has its `git diff` judged in
    // each directory the second `cd` can leave it in.
    if let Some((cwd, rest)) = super::super::safe_reads::leading_semicolon_cd_nested(model, context)
    {
        return Some(Split::whole(vec![(rest.clone(), Some(cwd)), (rest, None)]));
    }
    // `cd <dir> && <head>; <tail>`: the head runs only in `<dir>`, the tail
    // after it there or alone in the original directory when the `cd` failed.
    if let Some((cwd, rest, tail)) = super::super::safe_reads::leading_and_cd_nested(model, context)
    {
        return Some(Split {
            parts: vec![(rest, Some(cwd)), (tail, None)],
            reported_tail: true,
        });
    }
    // `cd <a> && git status && cd <b> && git log`: each run of steps between
    // `cd`s runs only in the directory the `cd`s before it entered. A run
    // that is not the last must be proven reads there, which change nothing
    // the reads after the next `cd` pick up; the last is judged in full.
    let parts = super::super::safe_reads::and_chained_cds(model, context)
        .or_else(|| and_chained_cds_before_report(model, context))?;
    let (_, earlier) = parts.split_last()?;
    earlier
        .iter()
        .all(|(part, cwd)| {
            let part_context = super::super::PathContext {
                cwd: cwd.as_deref().or(context.cwd),
                ..context
            };
            proven_reads(part, part_context, deadline, execution_environment)
        })
        .then(|| Split::whole(parts))
}

/// `cd <a> && git status && cd <b> && git log; echo "exit=$?"`: the same
/// `cd` chain with a trailing report. The report runs no Git and writes
/// nothing a read depends on, and it runs after every read, so the reads are
/// judged as the chain without it. Only the report forms
/// [`trailing_report_steps`](super::super::contained_wrapper::trailing_report_steps)
/// recognises are dropped; any other trailing step keeps the review.
fn and_chained_cds_before_report(
    model: &CanonicalCommandV1,
    context: super::super::PathContext<'_>,
) -> Option<Vec<(CanonicalCommandV1, Option<String>)>> {
    let reported =
        super::super::contained_wrapper::trailing_report_steps(model, &model.segments, 1);
    if reported == 0 || reported >= model.segments.len() {
        return None;
    }
    if model.segments[model.segments.len() - reported..]
        .iter()
        .any(super::super::git_read_after_allow::git_segment)
    {
        return None;
    }
    let mut head = model.clone();
    head.segments.truncate(model.segments.len() - reported);
    super::super::safe_reads::and_chained_cds(&head, context)
}
