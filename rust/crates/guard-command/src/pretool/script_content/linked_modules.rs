//! Python modules that are links to files another command step may write.
//!
//! `pkg.py` can be a symbolic link to `notes/a.md`. The scan would read the
//! old text of `notes/a.md` as the module, while the command it belongs to
//! may first write that file as data
//! (`workspace_redirects_data_writes`) and only then start Python. A link to
//! a data file, or to a file that does not exist yet, therefore counts as a
//! module the scan could not read.

use std::path::{Path, PathBuf};

/// Extensions Python's import system never loads by themselves.
pub(in crate::pretool) const DATA: &[&str] = &["md", "txt", "csv", "tsv", "json"];

/// Whether Python could load `candidate`: a file, or a link that may lead to
/// one by the time Python runs.
pub(super) fn may_load(candidate: &Path) -> bool {
    candidate.is_file() || candidate.is_symlink()
}

/// The file `module` names, or `module` itself when it leads nowhere, which
/// the scan then fails to read.
pub(super) fn target(module: PathBuf) -> PathBuf {
    std::fs::canonicalize(&module).unwrap_or(module)
}

/// The paths to read `module` under: the file it leads to and, for a module
/// reached through a link, the path as spelled too. Python resolves a relative
/// import from the package that holds the link (`pkg/mod.py`), not from the
/// folder its target sits in (`other/real.py`), so the scan searches both.
pub(super) fn locations(module: PathBuf) -> Vec<PathBuf> {
    let resolved = target(module.clone());
    if resolved == module {
        return vec![module];
    }
    vec![resolved, module]
}

/// Whether the resolved `module` is a data file, reached through a link.
pub(super) fn is_data(module: &Path) -> bool {
    DATA.contains(&super::extension(module).as_str())
}
