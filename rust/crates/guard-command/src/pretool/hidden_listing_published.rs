//! Hidden folders a repository keeps in order to publish them.

/// `.github` holds the workflows, actions and templates GitHub shows for the
/// repository, `.changeset` its pending release notes and `.well-known` the
/// documents a site serves to anyone. A developer's own notes, editor state
/// and tool settings are never kept in one, so these names settle for a
/// sibling checkout what a name such as `.private` cannot.
const PUBLISHED_DIRECTORIES: [&str; 3] = [".github", ".changeset", ".well-known"];

/// Whether `path` names the review owners GitHub reads from `.github`. The file
/// has no extension, so the document screen cannot admit it by one.
pub(super) fn owners_document(path: &std::path::Path) -> bool {
    path.file_name().is_some_and(|name| name == "CODEOWNERS")
        && path
            .parent()
            .and_then(std::path::Path::file_name)
            .is_some_and(|name| name == ".github")
}

/// Whether the lowercased names below a repository spell a document in one of
/// those folders, kept at the root of the repository. Another hidden name
/// anywhere below it, such as `.github/.private/notes.md`, is not published
/// content and answers no.
pub(super) fn published_document(leaf: &str, parents: &[String]) -> bool {
    parents.split_first().is_some_and(|(directory, below)| {
        PUBLISHED_DIRECTORIES.contains(&directory.as_str())
            && !leaf.starts_with('.')
            && !below.iter().any(|name| name.starts_with('.'))
    })
}
