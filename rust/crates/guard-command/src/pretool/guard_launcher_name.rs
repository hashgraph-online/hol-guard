//! Whether the bare name `hol-guard` could start some other program.
//!
//! Guard's own read-only commands run without a review, so the name has to
//! reach an installed launcher. The session's `PATH` says which file the name
//! starts: it must be this runtime's own launcher, or sit where installers put
//! one. Without a stamped `PATH`, a launcher in one of the project's own
//! program folders keeps the review instead.
//!
//! The hook's `PATH` is taken for the shell's. A shell that changes it later,
//! in a profile for example, is not seen here.

use std::path::{Path, PathBuf};

/// What the name can start, by the shells of a system.
struct Lookup {
    names: &'static [&'static str],
    /// `cmd` looks in the current folder before the search path.
    current_folder_first: bool,
}

const UNIX: Lookup = Lookup {
    names: &["hol-guard"],
    current_folder_first: false,
};
/// A Bash-like shell, an agent's built-in one included, starts a script without
/// a suffix, PowerShell a `.ps1`, and `cmd` the suffixes Windows ships in
/// `PATHEXT`.
const WINDOWS: Lookup = Lookup {
    names: &[
        "hol-guard",
        "hol-guard.exe",
        "hol-guard.com",
        "hol-guard.bat",
        "hol-guard.cmd",
        "hol-guard.ps1",
        "hol-guard.vbs",
        "hol-guard.vbe",
        "hol-guard.js",
        "hol-guard.jse",
        "hol-guard.wsf",
        "hol-guard.wsh",
        "hol-guard.msc",
    ],
    current_folder_first: true,
};
const HERE: Lookup = if cfg!(windows) { WINDOWS } else { UNIX };
const NAMES: &[&str] = HERE.names;
/// Folders a project's own tools put programs in.
const PROJECT_FOLDERS: &[&str] = &[
    "",
    "bin",
    ".venv/bin",
    "venv/bin",
    "node_modules/.bin",
    "Scripts",
    ".venv/Scripts",
    "venv/Scripts",
];

/// Whether `executable`, as written, may start a program that is not Guard.
/// A path spelling has its own screen and is not judged here.
pub(super) fn may_start_another(executable: &str, cwd: Option<&str>, home: Option<&str>) -> bool {
    if executable.contains(['/', '\\']) {
        return false;
    }
    let Some(cwd) = cwd.map(Path::new).filter(|cwd| cwd.is_absolute()) else {
        return true;
    };
    let account = ["HOME", "USERPROFILE"]
        .into_iter()
        .find_map(std::env::var_os);
    let home = home
        .map(Path::new)
        .or(account.as_deref().map(Path::new))
        .filter(|home| home.is_absolute() && home.parent().is_some());
    let own = own_launchers();
    match super::which_on_path::session_path() {
        Some(path) => on_path(&HERE, &path, cwd, home, &own),
        None => in_project(cwd, home, &own),
    }
}

fn on_path(lookup: &Lookup, path: &str, cwd: &Path, home: Option<&Path>, own: &[PathBuf]) -> bool {
    let started_from = lookup.current_folder_first.then(PathBuf::new);
    for entry in started_from.into_iter().chain(std::env::split_paths(path)) {
        let folder = cwd.join(&entry);
        // Which file of one folder starts depends on the shell, so each counts.
        let mut found = lookup
            .names
            .iter()
            .map(|name| folder.join(name))
            .filter(|file| runs(file))
            .peekable();
        if found.peek().is_some() {
            return found.any(|found| {
                let placed = entry.is_absolute()
                    && !in_working_tree(&found, cwd, home)
                    && (install_place(&found, home) || in_virtualenv(&found));
                !placed && !is_own(&found, own)
            });
        }
    }
    // The name starts nothing.
    false
}

fn in_project(cwd: &Path, home: Option<&Path>, own: &[PathBuf]) -> bool {
    let depth = if home.is_some() { usize::MAX } else { 1 };
    cwd.ancestors()
        .take(depth)
        .take_while(|folder| *folder == cwd || Some(*folder) != home)
        .flat_map(|folder| PROJECT_FOLDERS.iter().map(move |inner| folder.join(inner)))
        .flat_map(|folder| NAMES.iter().map(move |name| folder.join(name)))
        .any(|file| {
            runs(&file)
                && !is_own(&file, own)
                && (in_working_tree(&file, cwd, home) || !install_place(&file, home))
        })
}

/// Whether `file` is below the working directory or the checkout around it.
/// A session started in the home folder, or above it, does not make the whole
/// account its project.
pub(super) fn in_working_tree(file: &Path, cwd: &Path, home: Option<&Path>) -> bool {
    let above_home = |folder: &Path| home.is_some_and(|home| home.starts_with(folder));
    let checkout = cwd
        .ancestors()
        .take_while(|folder| !above_home(folder))
        .find(|folder| folder.join(".git").symlink_metadata().is_ok());
    [Some(cwd), checkout]
        .into_iter()
        .flatten()
        .filter(|folder| folder.parent().is_some() && !above_home(folder))
        .any(|folder| below(file, folder))
}

/// `file` is below `folder`, by its spelling or once links are followed.
fn below(file: &Path, folder: &Path) -> bool {
    file.starts_with(folder)
        || file
            .parent()
            .and_then(|parent| parent.canonicalize().ok())
            .zip(folder.canonicalize().ok())
            .is_some_and(|(parent, folder)| parent.starts_with(folder))
}

/// Where installers and version managers put programs: the system's program
/// folders, and an account's own hidden or application-data folders.
fn install_place(file: &Path, home: Option<&Path>) -> bool {
    let plain = file.components().all(|part| {
        !matches!(
            part,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    });
    if !plain {
        return false;
    }
    if let Some(rest) = home.and_then(|home| file.strip_prefix(home).ok()) {
        let rest = spelled(rest);
        return rest.starts_with('.')
            || rest.starts_with("bin/")
            || rest.starts_with("applications/")
            || rest.starts_with("library/")
            || (rest.starts_with("appdata/") && !rest.starts_with("appdata/local/temp/"));
    }
    let file = spelled(file);
    // A drive letter is dropped, so Windows roots are written once.
    let file = match file.as_bytes() {
        [drive, b':', b'/', ..] if drive.is_ascii_alphabetic() => &file[2..],
        _ => file.as_str(),
    };
    [
        "/applications/",
        "/bin/",
        "/home/linuxbrew/",
        "/library/",
        "/nix/",
        "/opt/",
        "/program files (x86)/",
        "/program files/",
        "/programdata/",
        "/python",
        "/run/current-system/",
        "/snap/",
        "/usr/",
    ]
    .iter()
    .any(|root| file.starts_with(root))
}

/// Whether `file` is a program of a Python environment, wherever that was made.
/// Asked only for a folder on the session's own `PATH` outside the project.
fn in_virtualenv(file: &Path) -> bool {
    let Some(scripts) = file.parent() else {
        return false;
    };
    scripts
        .file_name()
        .is_some_and(|name| name == "bin" || name == "Scripts")
        && scripts
            .parent()
            .is_some_and(|root| root.join("pyvenv.cfg").is_file())
}

fn spelled(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

/// The launchers that belong to the install this runtime runs from.
fn own_launchers() -> Vec<PathBuf> {
    std::env::current_exe()
        .map(|runtime| launchers_of(&runtime))
        .unwrap_or_default()
}

fn launchers_of(runtime: &Path) -> Vec<PathBuf> {
    let (depth, scripts) = if cfg!(windows) {
        (2, "Scripts")
    } else {
        (3, "bin")
    };
    let mut found = Vec::new();
    for (level, folder) in runtime.ancestors().enumerate().skip(1) {
        let name = folder.file_name().and_then(|name| name.to_str());
        match name {
            Some("site-packages" | "dist-packages") => {
                if let Some(prefix) = folder.ancestors().nth(depth) {
                    found.extend(NAMES.iter().map(|name| prefix.join(scripts).join(name)));
                }
                // A Windows user install keeps `Scripts` beside it.
                if let Some(beside) = folder.parent().filter(|_| cfg!(windows)) {
                    found.extend(NAMES.iter().map(|name| beside.join(scripts).join(name)));
                }
            }
            Some("versions" | "bundled") => {
                found.extend(folder.parent().map(|root| root.join("current-hol-guard")));
            }
            _ => {}
        }
        // A frozen Core sits beside its launcher.
        if level <= 3 {
            found.extend(NAMES.iter().map(|name| folder.join(name)));
        }
    }
    found
}

fn is_own(file: &Path, own: &[PathBuf]) -> bool {
    file.canonicalize().is_ok_and(|real| {
        own.iter()
            .any(|launcher| launcher.canonicalize().is_ok_and(|known| known == real))
    })
}

fn runs(file: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(file) else {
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
#[path = "guard_launcher_name_tests.rs"]
mod tests;
