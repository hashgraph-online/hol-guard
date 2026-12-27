//! The Python a Windows contained run starts.
//!
//! An all-users install is readable to the container and starts in place. A
//! complete Python installed for one user is copied beside the snapshot and
//! started from the copy: the container is never granted the live install or
//! anything else of the user profile. Which installations count is decided in
//! one place with the hook (`guard_command::pretool::windows_user_python`).
use super::{canonical, error, RestrictedPytestError, INVALID, UNAVAILABLE};
use guard_command::pretool::windows_user_python::distribution_root;
use std::path::{Path, PathBuf};

/// The program a staged Python starts, relative to the installation's root.
pub(super) const PROGRAM: &str = "python.exe";
/// The base packages one run copies at most. A larger `site-packages` would
/// cost every run more time than most of them need, so it is left out whole:
/// part of one would fail in ways that are harder to explain.
const MAX_PACKAGE_ENTRIES: usize = 2_000;
const MAX_PACKAGE_BYTES: u64 = 64 * 1024 * 1024;

/// Standard library folders a contained run has no use for: tests, programs
/// with a window, and the installer of pip.
const UNUSED_LIBRARY: [&str; 5] = ["test", "idlelib", "tkinter", "turtledemo", "ensurepip"];
const TEST_FOLDERS: [&str; 3] = ["test", "tests", "idle_test"];

/// Whether the base installation's `site-packages` goes with the copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Packages {
    Copied,
    /// The run never imports from it: a virtual environment, or `-S`.
    Unused,
    TooLarge,
}

/// A per-user Python the run starts from a copy.
#[derive(Debug)]
pub(super) struct PythonLaunch {
    pub(super) root: PathBuf,
    pub(super) packages: Packages,
    /// The live workspace the installation was judged against.
    workspace: PathBuf,
}

fn root_of(python: &Path, workspace: &Path) -> Option<PathBuf> {
    let home = guard_runtime_windows_process::user_profile_directory()?;
    distribution_root(python, workspace, Some(&home))
}

fn installed_for_all_users(executable: &Path) -> bool {
    guard_runtime_windows_process::trusted_install_roots()
        .iter()
        .filter_map(|root| canonical(root))
        .any(|root| executable.starts_with(root))
}

/// The interpreter a run may start: one installed for all users, or a
/// complete one of the user's own that is no part of `workspace`.
pub(crate) fn interpreter(path: &Path, workspace: &Path) -> Result<PathBuf, RestrictedPytestError> {
    let executable = canonical(path)
        .filter(|path| path.is_file())
        .ok_or_else(|| error(UNAVAILABLE, "The Python interpreter could not be resolved."))?;
    if installed_for_all_users(&executable) || root_of(&executable, workspace).is_some() {
        return Ok(executable);
    }
    Err(error(
        UNAVAILABLE,
        "Protected evaluation on Windows requires a Python installed for all users, or a complete one of your own outside the workspace.",
    ))
}

impl PythonLaunch {
    /// The copy `executable` needs, or `None` when it starts in place.
    /// `environment` is the virtual environment the run imports from.
    pub(super) fn of(
        executable: &Path,
        workspace: &Path,
        arguments: &[String],
        environment: Option<&Path>,
    ) -> Result<Option<Self>, RestrictedPytestError> {
        if installed_for_all_users(executable) {
            return Ok(None);
        }
        let root = root_of(executable, workspace).ok_or_else(changed)?;
        // Only plain flags at the front are read. The word after `-X` or `-W`
        // is a value even when it looks like a flag, so any other option ends
        // the scan and the packages are kept.
        let unused = environment.is_some_and(|environment| !shares_base_packages(environment))
            || arguments
                .iter()
                .take_while(|argument| {
                    matches!(argument.as_str(), "-I" | "-S" | "-IS" | "-SI" | "-u")
                })
                .any(|argument| matches!(argument.as_str(), "-S" | "-IS" | "-SI"));
        let packages = if unused {
            Packages::Unused
        } else if fits(&root.join("Lib").join("site-packages")) {
            Packages::Copied
        } else {
            Packages::TooLarge
        };
        Ok(Some(Self {
            root,
            packages,
            workspace: workspace.to_path_buf(),
        }))
    }

    /// Judges the installation again, right before it is copied. One that
    /// changed since the launch was read is refused.
    pub(super) fn still_installed(&self) -> Result<(), RestrictedPytestError> {
        if root_of(&self.root.join(PROGRAM), &self.workspace).as_ref() == Some(&self.root) {
            return Ok(());
        }
        Err(changed())
    }

    /// Explains a failed run that had no base packages to import.
    pub(super) fn failure_note(&self, status: i32) -> Option<&'static str> {
        (status != 0 && self.packages == Packages::TooLarge).then_some(
            "HOL Guard ran this without the packages installed in your Python, which are too large to copy into the sandbox. A missing import may be the cause; packages in a virtual environment are not limited this way.",
        )
    }
}

fn changed() -> RestrictedPytestError {
    error(
        INVALID,
        "The Python installation changed before the run started.",
    )
}

/// Whether the environment also imports from its base's `site-packages`, read
/// as Python's `site` reads it: the last value counts, and without one it does.
fn shares_base_packages(environment: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(environment.join("pyvenv.cfg")) else {
        return true;
    };
    text.lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(key, _)| {
            key.trim()
                .eq_ignore_ascii_case("include-system-site-packages")
        })
        .next_back()
        .is_none_or(|(_, value)| value.trim().eq_ignore_ascii_case("true"))
}

/// Whether the folder stays within the limits. Links are never followed, here
/// or by the copy. An installation without the folder has nothing to copy; one
/// that cannot be read does not fit.
fn fits(packages: &Path) -> bool {
    if packages
        .symlink_metadata()
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return true;
    }
    let (mut entries, mut bytes) = (0, 0);
    let mut folders = vec![packages.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let Ok(listing) = std::fs::read_dir(&folder) else {
            return false;
        };
        for entry in listing {
            let Ok((entry, data)) = entry.and_then(|entry| entry.metadata().map(|d| (entry, d)))
            else {
                return false;
            };
            if entry.file_name().eq_ignore_ascii_case("__pycache__") {
                continue;
            }
            entries += 1;
            if data.is_dir() {
                folders.push(entry.path());
            } else {
                bytes += data.len();
            }
            if entries > MAX_PACKAGE_ENTRIES || bytes > MAX_PACKAGE_BYTES {
                return false;
            }
        }
    }
    true
}

/// What the copy leaves out. At the root only the interpreter, its libraries,
/// `DLLs` and `Lib` are named, so documentation, headers, `Scripts` and any
/// file of the user's own beside them stay behind.
pub(super) fn withheld(packages: Packages) -> impl Fn(&Path) -> bool {
    move |relative: &Path| {
        let parts: Vec<String> = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy().to_lowercase())
            .collect();
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        if parts.contains(&"__pycache__") {
            return true;
        }
        match parts.as_slice() {
            ["dlls" | "lib"] => false,
            [file] => *file != PROGRAM && !file.ends_with(".dll"),
            ["dlls", rest @ ..] => rest.iter().any(|name| {
                name.starts_with("_tkinter")
                    || (name.ends_with(".dll")
                        && (name.starts_with("tcl") || name.starts_with("tk")))
            }),
            ["lib", "site-packages", ..] => packages != Packages::Copied,
            ["lib", first, rest @ ..] => {
                UNUSED_LIBRARY.contains(first)
                    || rest.iter().any(|name| TEST_FOLDERS.contains(name))
            }
            _ => true,
        }
    }
}

#[cfg(test)]
#[path = "windows_readonly_python_lists_tests.rs"]
mod lists_tests;
#[cfg(test)]
#[path = "windows_readonly_python_tests.rs"]
mod tests;
