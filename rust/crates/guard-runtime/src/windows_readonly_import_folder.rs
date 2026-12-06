//! The import folder a contained pytest run is given with `--python-path`.
//!
//! The run sees a private copy of the workspace, not the workspace. A folder
//! the copy leaves out (a link, or a directory the snapshot withholds such as
//! `node_modules`, `__pycache__`, `.git`, any `.venv` or a credential path)
//! would reach pytest as an import path that matches nothing, and the run
//! would report results that do not reflect the folder the command named.
use super::{error, withheld, INVALID};
use guard_command::restricted_command::RestrictedPytestError;
use regex::Regex;
use std::path::Path;

/// `folder` is read from `cwd`; the run's directory is the same folder in the
/// copy. Refuses a folder that is not a real directory below `workspace`, or
/// that the snapshot would withhold.
pub(super) fn require_copied(
    workspace: &Path,
    cwd: &Path,
    folder: &Path,
) -> Result<(), RestrictedPytestError> {
    let live = cwd.join(folder);
    let relative = live
        .strip_prefix(workspace)
        .map_err(|_| error(INVALID, "The import folder is outside the workspace."))?;
    let patterns: Vec<Regex> = guard_command::credential_patterns::patterns()
        .iter()
        .map(|pattern| Regex::new(pattern))
        .collect::<Result<_, _>>()
        .map_err(|_| error(super::UNAVAILABLE, "Credential patterns are unavailable."))?;
    if withheld(&patterns, None)(relative) {
        return Err(error(
            INVALID,
            "The import folder is not copied into the run.",
        ));
    }
    let mut walked = workspace.to_path_buf();
    for part in relative.components() {
        walked.push(part);
        let data = std::fs::symlink_metadata(&walked)
            .map_err(|_| error(INVALID, "The import folder does not exist."))?;
        if data.file_type().is_symlink() || !data.is_dir() {
            return Err(error(
                INVALID,
                "The import folder is not a plain directory.",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(workspace: &Path, name: &str) {
        std::fs::create_dir_all(workspace.join(name)).unwrap();
    }

    #[test]
    fn a_plain_workspace_folder_is_copied() {
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().canonicalize().unwrap();
        folder(&workspace, "src/pkg");
        for name in [".", "src", "src/pkg"] {
            assert!(
                require_copied(&workspace, &workspace, Path::new(name)).is_ok(),
                "{name}"
            );
        }
        assert!(require_copied(&workspace, &workspace.join("src"), Path::new("pkg")).is_ok());
    }

    #[test]
    fn a_missing_or_withheld_folder_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().canonicalize().unwrap();
        for name in [
            "node_modules/lib",
            "vendor/.venv/lib",
            "vendor/__pycache__",
            ".git/hooks",
        ] {
            folder(&workspace, name);
            assert!(
                require_copied(&workspace, &workspace, Path::new(name)).is_err(),
                "{name}"
            );
        }
        std::fs::write(workspace.join("file.py"), "").unwrap();
        for name in ["missing", "file.py", "src/missing"] {
            assert!(
                require_copied(&workspace, &workspace, Path::new(name)).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn a_linked_folder_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let workspace = temp.path().canonicalize().unwrap();
        folder(&workspace, "real/inner");
        let link = workspace.join("linked");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(workspace.join("real"), &link).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(workspace.join("real"), &link).is_ok();
        #[cfg(not(any(unix, windows)))]
        let made = false;
        if !made {
            return;
        }
        for name in ["linked", "linked/inner"] {
            assert!(
                require_copied(&workspace, &workspace, Path::new(name)).is_err(),
                "{name}"
            );
        }
    }
}
