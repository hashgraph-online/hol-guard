//! Which program a recovery command would start.
//!
//! A recovery command runs without a review, so its name is not enough: a
//! file called `hol-guard` in a project, or an earlier entry on `PATH`, would
//! run in its place. The program must be the launcher that belongs to this
//! install, found from the paths the install recorded.

use std::path::{Path, PathBuf};

const PROGRAM: &str = "hol-guard";
const DESKTOP_WRAPPER_MARKER: &str = "HOL_GUARD_DESKTOP_USER_PATH_SHIM";
const MACOS_BUNDLED: &str = "/Applications/HOL Guard.app/Contents/MacOS/hol-guard";
/// Folders a project's own tools put programs in.
const PROJECT_FOLDERS: [&str; 6] = [
    "",
    "bin",
    ".venv/bin",
    "venv/bin",
    "node_modules/.bin",
    "Scripts",
];
const WINDOWS_NAMES: [&str; 5] = [
    "hol-guard.exe",
    "hol-guard.cmd",
    "hol-guard.bat",
    "hol-guard.com",
    "hol-guard.ps1",
];

fn names() -> &'static [&'static str] {
    if cfg!(windows) {
        &WINDOWS_NAMES
    } else {
        &[PROGRAM]
    }
}

fn launcher_in(folder: &Path) -> PathBuf {
    folder.join(names()[0])
}

/// The launcher `pip` writes for packages installed under `root`.
fn script_of_package_root(root: &Path) -> Option<PathBuf> {
    let name = root.file_name()?.to_str()?;
    if !["site-packages", "dist-packages"].contains(&name) {
        return None;
    }
    let (depth, folder) = if cfg!(windows) {
        (2, "Scripts")
    } else {
        (3, "bin")
    };
    Some(launcher_in(&root.ancestors().nth(depth)?.join(folder)))
}

/// What the program of a recovery command would be.
#[derive(Debug, PartialEq)]
pub(crate) enum Launch {
    Installed,
    /// Some other program; the installed launcher, spelled for a shell.
    Other(Option<String>),
}

/// Where the program is looked for.
pub(crate) struct Shell<'a> {
    pub(crate) workdir: Option<&'a Path>,
    pub(crate) search_path: &'a str,
    pub(crate) home: Option<&'a Path>,
}

pub(crate) struct Launchers(Vec<PathBuf>);

impl Launchers {
    /// Every launcher recorded for this install: the ones the daemon-start
    /// command names, then the ones found beside this runtime.
    pub(crate) fn for_install(start: &[String], runtime: Option<&Path>) -> Self {
        let mut found = Self::from_start_command(start).0;
        found.extend(
            runtime
                .into_iter()
                .flat_map(|path| Self::from_runtime(path).0),
        );
        Self(found)
    }

    /// From the daemon-start command: a Python install names its interpreter
    /// and package root, a frozen one its own executable.
    fn from_start_command(start: &[String]) -> Self {
        let Some(program) = start
            .first()
            .map(Path::new)
            .filter(|path| path.is_absolute())
        else {
            return Self(Vec::new());
        };
        // `sys.path.insert(0, '<package root>')` in the recorded bootstrap.
        let root = start.iter().find_map(|argument| {
            let quoted = argument.split_once("sys.path.insert(0, ")?.1;
            let quote = quoted.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
            let inner = quoted[1..].split_once(quote)?.0;
            Some(PathBuf::from(inner.replace("\\\\", "\\")))
        });
        let Some(root) = root else {
            return Self(vec![program.to_path_buf()]);
        };
        // The package's own script comes first: the interpreter may be a
        // system or framework Python, outside the environment it serves.
        let mut found: Vec<PathBuf> = script_of_package_root(&root).into_iter().collect();
        // A Windows user install keeps `Scripts` beside `site-packages`.
        if cfg!(windows) {
            found.extend(
                root.parent()
                    .map(|folder| launcher_in(&folder.join("Scripts"))),
            );
        }
        found.extend(program.parent().map(launcher_in));
        Self(found)
    }

    /// From where this runtime is installed. The daemon, which holds no hook
    /// command, has only this.
    pub(crate) fn from_runtime(executable: &Path) -> Self {
        let mut found: Vec<PathBuf> = executable
            .ancestors()
            .filter_map(script_of_package_root)
            .collect();
        // A frozen Core sits beside its launcher.
        found.extend(
            executable
                .ancestors()
                .skip(1)
                .take(3)
                .map(launcher_in)
                .filter(|path| path.is_file()),
        );
        // Desktop's versioned and bundled Cores keep a stable launcher.
        found.extend(
            executable
                .ancestors()
                .filter(|folder| {
                    folder
                        .file_name()
                        .is_some_and(|name| name == "versions" || name == "bundled")
                })
                .filter_map(Path::parent)
                .map(|root| root.join("current-hol-guard"))
                .filter(|path| path.is_file()),
        );
        if cfg!(target_os = "macos") {
            found.push(PathBuf::from(MACOS_BUNDLED));
        }
        Self(found)
    }

    /// Whether `path` is one of the recorded launchers, a link to one, or
    /// Desktop's wrapper that only starts one.
    fn holds(&self, path: &Path) -> bool {
        let Ok(real) = path.canonicalize() else {
            return false;
        };
        self.0.iter().any(|launcher| {
            if launcher.canonicalize().is_ok_and(|known| known == real) {
                return true;
            }
            let Some(text) = launcher.to_str() else {
                return false;
            };
            let wrapper = format!(
                "#!/bin/sh\n# {DESKTOP_WRAPPER_MARKER}\nset -eu\nexec '{}' \"$@\"\n",
                text.replace('\'', "'\\''")
            );
            small(&real).is_some_and(|bytes| bytes == wrapper.as_bytes())
                // Windows installers copy the launcher instead of linking it.
                || (cfg!(windows)
                    && small(&real).is_some_and(|copy| small(launcher) == Some(copy)))
        })
    }

    /// The installed launcher as a command can spell it.
    pub(crate) fn spelled(&self) -> Option<String> {
        let path = self.0.iter().find(|path| path.is_file())?.to_str()?;
        if path.chars().all(plain_path_character) {
            Some(path.to_owned())
        } else {
            (!path.contains(['\'', '\n'])).then(|| format!("'{path}'"))
        }
    }

    /// `program` is the bare name or an absolute path.
    pub(crate) fn judge(&self, program: &str, shell: &Shell<'_>) -> Launch {
        let installed = if program == PROGRAM {
            self.first_on_path(shell) && !self.shadowed(shell)
        } else {
            self.holds(Path::new(program))
        };
        if installed {
            Launch::Installed
        } else {
            Launch::Other(self.spelled())
        }
    }

    fn first_on_path(&self, shell: &Shell<'_>) -> bool {
        let entries = std::env::split_paths(shell.search_path).map(|entry| {
            if entry.is_absolute() {
                Some(entry)
            } else {
                shell.workdir.map(|workdir| workdir.join(entry))
            }
        });
        // `cmd` looks in its own folder before `PATH`.
        let first = cfg!(windows).then(|| shell.workdir.map(Path::to_path_buf));
        for folder in first.into_iter().chain(entries) {
            // An entry whose folder is unknown could hold anything.
            let Some(folder) = folder else {
                return false;
            };
            let found = names()
                .iter()
                .map(|name| folder.join(name))
                .find(|path| runs(path));
            if let Some(found) = found {
                return self.holds(&found);
            }
        }
        false
    }

    /// A shell that sources a profile may search project folders this hook's
    /// `PATH` does not name, so a stranger in one of them counts.
    fn shadowed(&self, shell: &Shell<'_>) -> bool {
        let Some(workdir) = shell.workdir else {
            return true;
        };
        workdir
            .ancestors()
            .take_while(|folder| *folder == workdir || Some(*folder) != shell.home)
            .flat_map(|folder| PROJECT_FOLDERS.iter().map(move |inner| folder.join(inner)))
            .flat_map(|folder| names().iter().map(move |name| folder.join(name)))
            .any(|path| path.symlink_metadata().is_ok() && !path.is_dir() && !self.holds(&path))
    }
}

pub(crate) fn plain_path_character(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, '/' | '.' | '_' | '-' | '+')
        || (cfg!(windows) && matches!(c, '\\' | ':'))
}

fn small(path: &Path) -> Option<Vec<u8>> {
    let metadata = std::fs::metadata(path).ok()?;
    (metadata.is_file() && metadata.len() <= 4 * 1024 * 1024)
        .then(|| std::fs::read(path).ok())
        .flatten()
}

fn runs(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    let executable = {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    };
    #[cfg(not(unix))]
    let executable = true;
    metadata.is_file() && executable
}

#[cfg(all(test, unix))]
#[path = "codex_hook_bridge_recovery_launcher_tests.rs"]
mod tests;
