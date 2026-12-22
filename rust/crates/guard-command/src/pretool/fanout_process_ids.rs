//! The `xargs` reads: names a walk prints, object names `git merge-base`
//! prints, and process ids `pgrep` prints for `ps`.

use super::super::{fanout_reads, PathContext};
use crate::read_only_fanout::process;
use crate::{CanonicalCommandV1, CommandSegmentV1};

/// Whether an `xargs` segment only reads what its producer names.
pub(in crate::pretool) fn safe_xargs(
    model: &CanonicalCommandV1,
    segment: &CommandSegmentV1,
    context: PathContext<'_>,
) -> bool {
    fanout_reads::safe_xargs(model, segment, context)
        || fanout_reads::safe_listing_xargs(model, segment, context)
        || fanout_reads::safe_git_xargs(model, segment, context)
        || safe_process_xargs(model, segment)
}

/// `pgrep -f build | head -3 | xargs ps -o pid,etime -p`: the same report
/// `ps -p 4120` prints. Each stage before it is proven as its own segment.
fn safe_process_xargs(model: &CanonicalCommandV1, segment: &CommandSegmentV1) -> bool {
    let Some(index) = model
        .segments
        .iter()
        .position(|candidate| candidate.span.start == segment.span.start)
    else {
        return false;
    };
    fanout_reads::plain(segment)
        && fanout_reads::words_as_written(segment)
        && process::xargs_reports(
            &model.segments[..index],
            segment.pipeline_index,
            &segment.execution_context,
            &segment.arguments,
        )
        && process::xargs_ps(&segment.arguments)
            .is_some_and(|child| super::safe_ps_arguments(&child))
}
