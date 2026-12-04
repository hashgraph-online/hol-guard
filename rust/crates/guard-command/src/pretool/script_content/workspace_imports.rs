//! Scratch scripts outside the workspace that import the workspace.

use std::path::Path;

use super::Language;

/// Whether the script at `path`, outside `workspace`, does none of the things
/// the sandbox cannot serve, where every local module it imports lies inside
/// `workspace`. The sandbox reads the workspace, so a scratch script that puts
/// the project on `sys.path` (`sys.path.insert(0, '/work/repo')`) and imports
/// it runs there as the same script fed `PYTHONPATH` does. A module the scan
/// could not read, or one outside the workspace, keeps the review. So does a
/// `sys.path` entry that is relative or computed: it resolves from a working
/// directory this reader does not know, so the module it supplies may be one
/// the scan never read.
pub(in crate::pretool) fn clean_within(language: Language, path: &Path, workspace: &Path) -> bool {
    if language == Language::Python
        && !super::read_text(path).is_some_and(|source| {
            super::python_path_entries::only_absolute(&super::code_lines(language, &source))
        })
    {
        return false;
    }
    if super::standalone_clean(language, path) {
        return true;
    }
    let Some((sources, files, complete)) =
        super::read_graph_files(language, super::Entry::File(path.to_path_buf()), &[], None)
    else {
        return false;
    };
    let Ok(workspace) = std::fs::canonicalize(workspace) else {
        return false;
    };
    complete
        && files.iter().skip(1).all(|file| {
            file.as_deref()
                .and_then(|file| std::fs::canonicalize(file).ok())
                .is_some_and(|file| file.starts_with(&workspace))
        })
        && sources.iter().all(|source| {
            super::fed::source_clean(language, source)
                && (language != Language::Python
                    || super::python_path_entries::only_absolute(&super::code_lines(
                        language, source,
                    )))
        })
}
