//! `cd <dir> && sed -i 's/old/new/' FILE`: an in-place edit after a leading
//! `cd`. The edit is the one [`sed_edits`] proves without the `cd`, read
//! again in the directory the `cd` names.
//!
//! The list has one `cd`, first and joined by `&&`, so the edit runs only
//! where the `cd` led. The directory is inside the workspace, or in a linked
//! worktree of its repository, and no name between that root and the
//! directory is hidden: `cd .github/workflows && sed -i ...` keeps the review
//! that `sed -i ... .github/workflows/ci.yml` has. Every other step only
//! reads, so none can change what the edited name opens.
//!
//! macOS is left out. Its everyday spelling of the edit runs in the
//! workspace sandbox, and this proof would release it to the host.

use super::super::super::{sed_edits, PathContext};
use super::{
    cwd_effectful_segment, exact_safe_segment_with_context, mutation_directory_stays_in_workspace,
    verified_cwd_compound_context,
};
use crate::CanonicalCommandV1;

/// The directory the edits of a `cd <dir> && ...` list run in, and the list
/// without its `cd`. `None` when the list edits nothing in place.
fn entered(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<(String, CanonicalCommandV1)> {
    let first = model.segments.first()?;
    let rest = &model.segments[1..];
    if cfg!(target_os = "macos")
        || first.path_overridden
        || !first.wrapper_chain.is_empty()
        || !rest.iter().any(edits_in_place)
        || rest.iter().any(cwd_effectful_segment)
    {
        return None;
    }
    let cwd = verified_cwd_compound_context(model, context)?;
    if !mutation_directory_stays_in_workspace(&cwd, context)
        || !sed_edits::plain_edit_directory(&cwd, context)
    {
        return None;
    }
    let mut rest = model.clone();
    rest.segments.remove(0);
    Some((cwd, rest))
}

fn edits_in_place(segment: &crate::CommandSegmentV1) -> bool {
    segment.executable.as_deref() == Some("sed") && sed_edits::in_place_segment(segment)
}

/// Every step after the `cd` is proven in the directory it names.
pub(super) fn exact_safe_entered_edits(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    entered(model, context).is_some_and(|(cwd, rest)| {
        let there = PathContext {
            cwd: Some(&cwd),
            ..context
        };
        rest.segments.iter().all(|segment| {
            exact_safe_segment_with_context(&rest, segment, allow_git_helper_context, there)
        })
    })
}

/// The step at `index` is an in-place edit proven after the leading `cd`.
/// The compatibility layer uses it as it uses
/// [`sed_edits::proven_in_place_segment`].
pub(crate) fn proven_entered_edit(
    model: &CanonicalCommandV1,
    index: usize,
    context: PathContext<'_>,
) -> bool {
    index > 0
        && model.segments.get(index).is_some_and(edits_in_place)
        && entered(model, context).is_some_and(|(cwd, rest)| {
            let there = PathContext {
                cwd: Some(&cwd),
                ..context
            };
            exact_safe_segment_with_context(&rest, &rest.segments[index - 1], false, there)
        })
}
