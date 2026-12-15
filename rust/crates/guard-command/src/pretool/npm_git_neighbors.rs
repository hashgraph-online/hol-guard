//! Git reads that may sit beside a package manager's read-only listing.

/// A Git step beside the package manager's read that is itself a proven Git
/// read that needs no configuration probe, such as `git status`. It writes
/// no `.npmrc` and no installed tree, so the listing reads what it would read alone. Reads that can
/// start a configured helper (`git log` pages, `git show` converts blobs) need
/// the configuration probe to clear them first; this check passes no helper
/// context, so they keep the listing under review. A Git step that writes
/// (`git checkout -- .npmrc`, `git config ...`) is not a read and keeps the
/// listing under review.
pub(super) fn git_read_neighbor(
    segment: &crate::CommandSegmentV1,
    context: super::PathContext<'_>,
) -> bool {
    let stripped = super::segment_proof::without_stderr_merge(segment);
    let segment = stripped.as_ref().unwrap_or(segment);
    !segment.path_overridden
        && segment.wrapper_chain.is_empty()
        && segment.environment_names.is_empty()
        && !segment.text.contains(['>', '<', '$', '`'])
        && super::git_reads::safe_git_arguments(&segment.arguments, false, context)
}
