//! Whether a folder below a repository's hidden directory belongs to the
//! checkout the session works in.

use std::path::Path;

/// Whether `canonical`, a folder inside a repository's hidden directory, sits
/// in the checkout the session works in, outside any administrative tree a
/// `.git` pointer names. A content search rooted there opens what a read of
/// the same files would open, so it is held to the content-read rule: a
/// sibling checkout's `.notes` keep their review even when they are tracked
/// and clean.
pub(in crate::pretool) fn session_checkout_folder(
    canonical: &Path,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let Some(repository) = super::enclosing_work_tree(canonical, home_dir) else {
        return false;
    };
    let Some(home) = home_dir.and_then(|value| std::fs::canonicalize(value).ok()) else {
        return false;
    };
    !home.starts_with(repository)
        && !super::administrative_tree_holds(repository, canonical)
        && super::working_in(repository, &home, home_dir, cwd, false)
}
