//! Names-only recursive listings rooted at a repository's own hidden
//! directory: `ls -R .github`, `tree .husky`, `find .next/static -type f`, or
//! a harness's directory-listing tool pointed at `.next`.
//!
//! A one-level `ls -la .next` already prints these names, and a recursive
//! listing prints nothing a reader opens. The root must be a hidden directory
//! a repository listing may name ([`repository_hidden_directory`]), so agent
//! state, credential stores, harness homes and `.env*` keep their review. The
//! repository's administrative directory keeps it too, wherever a `.git`
//! pointer puts it. The root is walked as itself, never through a link, and
//! every descendant still clears the bounded metadata walk, so a
//! credential-named file or an unlisted hidden entry below the root keeps
//! asking. Content readers never take this route: `grep -r` over `.next`
//! could reach a server bundle a direct read would screen.
//!
//! [`repository_hidden_directory`]: crate::pretool::read_paths::repository_hidden_directory
use super::tree::{expanded_operand, walk, walk_skipping_hidden, HAZARDS};
use super::ReadContext;

/// A names-only recursive listing whose root no ordinary read admits: the Oh
/// My Pi agent-state root, or a repository's own hidden directory.
pub(super) fn names_only_root_listing(
    value: &str,
    context: ReadContext<'_>,
    lists_hidden: bool,
) -> bool {
    super::agent_root::agent_root_listing(value, context, true)
        || repository_hidden_listing_walk(value, context, lists_hidden)
}

/// Whether `value` is a names-only recursive listing root that a repository
/// hidden-directory listing admits. `lists_hidden` is whether the lister
/// prints hidden names below the root (`ls -a`, `find`, `du`).
pub(super) fn repository_hidden_listing_walk(
    value: &str,
    context: ReadContext<'_>,
    lists_hidden: bool,
) -> bool {
    // `~` expands to home here, but the walk joins it to the working folder.
    // A `..` component is the screen's to judge: it resolves the parent
    // physically, as the kernel does for the walk below.
    if value.is_empty()
        || value.starts_with(['-', '~'])
        || value.contains(HAZARDS)
        // The screen judges the trimmed spelling; the walk must name the same.
        || value != value.trim()
        || !crate::pretool::read_paths::repository_hidden_directory(
            value,
            context.home_dir,
            context.cwd,
        )
    {
        return false;
    }
    let Some(root) = expanded_operand(value, context) else {
        return false;
    };
    // The operand itself must be the directory, not a link that names one:
    // the walk reads each entry with `lstat` and would refuse the link anyway,
    // and the canonical form must be the spelling the screen above judged.
    let Ok(metadata) = std::fs::symlink_metadata(&root) else {
        return false;
    };
    if !metadata.is_dir() {
        return false;
    }
    let Ok(canonical) = std::fs::canonicalize(&root) else {
        return false;
    };
    if super::git_admin::administrative_overlap(&canonical) {
        return false;
    }
    // Walked as if links were followed: any link below a hidden root refuses
    // the proof, so `ls -lR` cannot print where a planted link points.
    if lists_hidden {
        walk(canonical, &[], &[], false, true)
    } else {
        walk_skipping_hidden(canonical, &[], &[], false, true)
    }
}

/// The canonical folder `value` names when a structured content search may
/// start there: a folder below a repository's own hidden directory, such as
/// `.notes/review` or `.fuzz`, whose whole tree the committed-hidden proof
/// covers. Every file in it is tracked, small and secret-free, so a search
/// rooted there reads only what a search of the repository root would read
/// through the same proof. The walk below the root still screens each entry.
pub(super) fn committed_hidden_search_root(
    value: &str,
    context: ReadContext<'_>,
) -> Option<std::path::PathBuf> {
    if value.is_empty()
        || value.starts_with(['-', '~'])
        || value.contains(HAZARDS)
        || value != value.trim()
        || value.split(['/', '\\']).any(|part| part == "..")
        || !crate::pretool::read_paths::repository_hidden_directory(
            value,
            context.home_dir,
            context.cwd,
        )
    {
        return None;
    }
    let root = expanded_operand(value, context)?;
    if !std::fs::symlink_metadata(&root).is_ok_and(|metadata| metadata.is_dir())
        || guard_secure_fs::contains_symlink_component(&root)
    {
        return None;
    }
    let canonical = std::fs::canonicalize(&root).ok()?;
    let repository = crate::pretool::read_paths::hidden_listing::session::session_checkout_folder(
        &canonical,
        context.home_dir,
        context.cwd,
    )?;
    (super::tree::screened_below(repository, &canonical)
        && !super::git_admin::administrative_overlap(&canonical)
        && super::tree::committed_hidden(&canonical, false))
    .then(|| canonical.clone())
}
