//! Whether a folder below a repository's hidden directory belongs to the
//! checkout the session works in.

use std::path::Path;

/// The checkout holding `canonical`, a folder inside a repository's hidden directory, sits
/// in the checkout the session works in, outside any administrative tree a
/// `.git` pointer names. A content search rooted there opens what a read of
/// the same files would open, so it is held to the content-read rule: a
/// sibling checkout's `.notes` keep their review even when they are tracked
/// and clean. `None` when the folder belongs to no such checkout.
pub(in crate::pretool) fn session_checkout_folder<'a>(
    canonical: &'a Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> Option<&'a Path> {
    let repository = super::enclosing_work_tree(canonical, home_dir)?;
    let home = home_dir.and_then(|value| std::fs::canonicalize(value).ok())?;
    (!home.starts_with(repository)
        && !super::administrative_tree_holds(repository, canonical)
        && super::working_in(repository, &home, home_dir, cwd, false))
    .then_some(repository)
}
