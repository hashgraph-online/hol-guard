//! A Python installed for one user, started from a private copy.
//!
//! The container reads nothing of the user profile, and the live installation
//! is never granted to it, so a per-user Python is copied beside the snapshot
//! and started from there. It has a folder of its own next to a staged virtual
//! environment, because a pytest run can need both.
use super::{copy_tree, grant_snapshot, AppContainer, Budget, Limits, Linked};
use crate::bound_fs::{self, Directory};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The directory beside the snapshot that holds a staged Python.
const STAGED_PYTHON: &str = "python";
/// Stands in an environment value for the staged Python's folder, which only
/// exists once the run has begun.
pub const PYTHON_FOLDER: &str = "{hol-guard-python}";
/// A `pyvenv.cfg` holds a handful of `key = value` lines.
const PYVENV_CFG_MAX_BYTES: u64 = 64 * 1024;

pub struct StagedPython<'a> {
    /// The live installation, read and never written.
    pub source: &'a Path,
    /// The installation-relative program the run starts from the copy.
    pub program: &'a Path,
    /// The run's virtual environment inside the workspace, relative to it. A
    /// staged environment outside the workspace needs no name here.
    pub environment: Option<&'a Path>,
    /// Installation-relative paths that never enter the copy.
    pub withhold: &'a dyn Fn(&Path) -> bool,
    pub max_entries: usize,
    pub max_bytes: usize,
}

/// Where `staging` holds the copy.
pub(super) fn folder(staging: &Path) -> PathBuf {
    staging.join(STAGED_PYTHON)
}

/// Copies the installation and returns the program to start.
pub(super) fn stage(
    python: &StagedPython<'_>,
    staging: &Path,
    container: &AppContainer,
) -> io::Result<PathBuf> {
    bound_fs::relative_components(python.program)?;
    let target = folder(staging);
    fs::create_dir(&target)?;
    let source = Directory::open(python.source)?;
    copy_tree(
        &source,
        Path::new("."),
        &target,
        &Limits {
            withhold: python.withhold,
            linked: Linked::PackageStores,
            max_entries: python.max_entries,
            max_bytes: python.max_bytes,
        },
        &mut Budget::default(),
    )?;
    grant_snapshot(container, &target)?;
    Ok(target.join(python.program))
}

/// Has the copy of a virtual environment name the copy of its base Python.
/// The live one is in the user profile, which the run cannot read.
pub(super) fn rehome(environment: &Path, staging: &Path) -> io::Result<()> {
    let file = environment.join("pyvenv.cfg");
    if fs::symlink_metadata(&file)?.len() > PYVENV_CFG_MAX_BYTES {
        return Err(bound_fs::changed());
    }
    let text = rehomed(&fs::read_to_string(&file)?, &folder(staging));
    fs::write(&file, text)
}

/// `text` with `home` moved to `python`, and without the other keys that name
/// the live installation.
fn rehomed(text: &str, python: &Path) -> String {
    let mut lines = vec![format!("home = {}", python.display())];
    lines.extend(
        text.lines()
            .filter(|line| {
                let key = line.split('=').next().unwrap_or_default().trim();
                ![
                    "home",
                    "executable",
                    "command",
                    "base-prefix",
                    "base-exec-prefix",
                    "base-executable",
                ]
                .iter()
                .any(|named| key.eq_ignore_ascii_case(named))
            })
            .map(str::to_owned),
    );
    lines.push(String::new());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copied_environment_names_the_copied_python_and_nothing_live() {
        let live = r"C:\Users\someone\Python312";
        let text = format!(
            "Home = {live}\r\ninclude-system-site-packages = true\r\nversion = 3.12.10\r\n\
             executable = {live}\\python.exe\r\ncommand = {live}\\python.exe -m venv x\r\n\
             base-prefix = {live}\r\nbase-exec-prefix = {live}\r\nbase-executable = {live}\r\n"
        );
        assert_eq!(
            rehomed(&text, Path::new(r"C:\stage\python")),
            "home = C:\\stage\\python\ninclude-system-site-packages = true\nversion = 3.12.10\n"
        );
    }
}
