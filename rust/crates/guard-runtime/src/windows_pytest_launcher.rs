//! How the Windows pytest planner finds the launcher a command names: a path
//! read from the working directory, or a bare name read from the search path
//! the hook recorded, each completed with the extensions a Windows shell adds.
use std::path::{Path, PathBuf};

/// The spellings a launcher is found under when the command names it without
/// a path. `PATHEXT` decides this for a shell; the three that matter here are
/// what `venv`, `virtualenv` and `uv` write into `Scripts`, and the bare name
/// is what a POSIX-shaped environment leaves for Git Bash.
const LAUNCHER_EXTENSIONS: [&str; 3] = [".exe", ".cmd", ".bat"];

/// The file a command's first word names.
///
/// A command that carries a path is resolved against the working directory. A
/// bare name is resolved on the search path the hook recorded, which is how an
/// activated environment's `pytest -q` or `python -m pytest` names an
/// interpreter at all. Resolution does not decide whether the profile applies:
/// the launcher still has to sit in a virtual environment inside the
/// workspace, which is checked once it is known.
pub(super) fn resolved(name: &str, cwd: &Path, search_path: &str) -> Option<PathBuf> {
    if name.contains('/') || name.contains('\\') {
        // An activation hands the shell's own lookup to the environment's
        // `bin`, written as a path: `.venv/bin/python3` is the
        // `bin/python3.exe` a Windows environment holds, which the shell
        // completes the same way it does a bare name.
        return located(&cwd.join(name)).or_else(|| {
            LAUNCHER_EXTENSIONS
                .iter()
                .find_map(|extension| located(&cwd.join(format!("{name}{extension}"))))
        });
    }
    let mut names = vec![name.to_owned()];
    names.extend(
        LAUNCHER_EXTENSIONS
            .iter()
            .map(|extension| format!("{name}{extension}")),
    );
    // The shell skips a directory without `python3`, such as an environment's
    // `Scripts`, so the whole search path is tried for the real spelling first.
    // Only when none exists anywhere does the POSIX name read `python.exe`, the
    // interpreter a Windows `venv` writes in its place; the search path's order
    // still decides which one.
    let found = crate::windows_readonly::first_on_path(&names, search_path).or_else(|| {
        python3_alias(name)
            .then(|| {
                crate::windows_readonly::first_on_path(&["python.exe".to_owned()], search_path)
            })
            .flatten()
    });
    found.as_deref().and_then(located)
}

/// A launcher's place, with its directory resolved and its own name kept.
///
/// An environment's `bin/python3` is often a link to the install it was made
/// from. Following that link would place the launcher in the install and lose
/// the environment it was named through; Python itself finds `pyvenv.cfg`
/// beside the name it was started by. The launcher is never run, only used to
/// find that environment, whose recorded base install is checked on its own.
fn located(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let directory = crate::windows_readonly::canonical(path.parent()?)?;
    let launcher = directory.join(name);
    launcher.is_file().then_some(launcher)
}

/// `python3` and `python3.<minor>`, the names a POSIX environment gives its
/// interpreter and a Windows one does not.
fn python3_alias(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    stem == "python3"
        || stem.strip_prefix("python3.").is_some_and(|minor| {
            !minor.is_empty() && minor.bytes().all(|byte| byte.is_ascii_digit())
        })
}
