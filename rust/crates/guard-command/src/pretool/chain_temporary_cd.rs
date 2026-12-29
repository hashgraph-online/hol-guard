//! A chain that changes directory once before peers that save to an absolute
//! temporary file: `cd ../other && git show HEAD:notes.txt > /tmp/notes.txt`.
//!
//! [`temporary_peers`](super::chain_temporary::temporary_peers) keeps `cd` out
//! of its peers, because a later relative target would land wherever the `cd`
//! leads. A temporary target is absolute, with no `.`, `..` or hidden part, so
//! a `cd` cannot move it, and a `cd` creates no link and renames no file. The
//! same read without the redirect, and the same redirect without the `cd`,
//! were both allowed, while the two together asked for review. The projected
//! command still carries the `cd`, so the rest of the pipeline proves the
//! directory change exactly as it does without a redirect.

use crate::CanonicalCommandV1;

/// `model` passes [`temporary_peers`](super::chain_temporary::temporary_peers)
/// as written, or once a single leading plain `cd` is set aside.
pub(super) fn temporary_peers_after_cd(model: &CanonicalCommandV1) -> bool {
    super::chain_temporary::temporary_peers(model)
        || without_leading_cd(model)
            .is_some_and(|rest| super::chain_temporary::temporary_peers(&rest))
}

/// The model with its first segment removed, when that segment is `cd` with
/// one operand and nothing else: no option such as `-P` or `-`, no wrapper,
/// no environment setting and no overridden path. A second `cd` stays in the
/// remainder, where `temporary_peers` refuses it.
pub(super) fn without_leading_cd(model: &CanonicalCommandV1) -> Option<CanonicalCommandV1> {
    let (first, rest) = model.segments.split_first()?;
    let plain_cd = first.executable.as_deref() == Some("cd")
        && first.wrapper_chain.is_empty()
        && first.environment_names.is_empty()
        && !first.path_overridden
        && matches!(first.arguments.as_slice(), [operand] if !operand.starts_with('-'));
    if !plain_cd || rest.is_empty() {
        return None;
    }
    let mut remainder = model.clone();
    remainder.segments = rest.to_vec();
    Some(remainder)
}
