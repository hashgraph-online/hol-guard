//! Hidden folders a repository keeps in order to publish them.

use std::path::Path;

/// `.github` holds the workflows, actions and templates GitHub shows for the
/// repository, `.changeset` its pending release notes and `.well-known` the
/// documents a site serves to anyone. A developer's own notes, editor state
/// and tool settings are never kept in one, so these names settle for a
/// sibling checkout what a name such as `.private` cannot.
const PUBLISHED_DIRECTORIES: [&str; 3] = [".github", ".changeset", ".well-known"];

/// Whether `path` names the review owners GitHub reads from the `.github` at
/// the root of the checkout `work_tree` finds. The file has no extension, so
/// the document screen cannot admit it by one.
pub(super) fn owners_document<'path>(
    path: &'path Path,
    work_tree: impl FnOnce() -> Option<&'path Path>,
) -> bool {
    path.ends_with(".github/CODEOWNERS")
        && work_tree().is_some_and(|root| path == root.join(".github/CODEOWNERS"))
}

/// Whether another checkout's `path`, spelled `leaf` below `parents`, is a
/// document that checkout publishes.
///
/// The folder name alone proves nothing: a draft saved under `.github` is not
/// published until it is committed. So the checkout's index has to list the
/// file and the secret scan has to find nothing in it. A checkout a tool keeps
/// below a hidden directory of the home folder is not a project beside the
/// session's, and its own hidden folders keep their review.
pub(super) fn sibling_document(
    path: &Path,
    repository: &Path,
    home: &Path,
    leaf: &str,
    parents: &[String],
) -> bool {
    published_document(leaf, parents)
        && repository.strip_prefix(home).is_ok_and(|below| {
            !below
                .components()
                .any(|part| part.as_os_str().to_string_lossy().starts_with('.'))
        })
        && crate::pretool::search_scope_tracked::names::committed_clean(path)
}

/// Whether the lowercased names below a repository spell a document in one of
/// those folders, kept at the root of the repository. Another hidden name
/// anywhere below it, such as `.github/.private/notes.md`, is not published
/// content and answers no.
fn published_document(leaf: &str, parents: &[String]) -> bool {
    parents.split_first().is_some_and(|(directory, below)| {
        PUBLISHED_DIRECTORIES.contains(&directory.as_str())
            && !leaf.starts_with('.')
            && !below.iter().any(|name| name.starts_with('.'))
    })
}
