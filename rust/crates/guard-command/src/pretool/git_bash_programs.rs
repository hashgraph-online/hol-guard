//! `ls -l /usr/bin/env` on Windows.
//!
//! Git Bash reads `/usr/bin` and `/bin` from its own install, so the `ls`
//! there lists `<Git>\usr\bin\env.exe`. Windows sees the same words as a path
//! with no drive, so no other listing proof reads them as absolute and a plain
//! look at a system program was held. This proof maps the words to the Git
//! Bash install on the search path and admits the listing only when it names
//! that folder or a program file in it, so the listing prints program names
//! and their metadata and nothing else.

use std::path::{Path, PathBuf};

/// A listing operand under Git Bash's program folder: `None` for the folder
/// itself, or the program name after it.
fn program_operand(value: &str) -> Option<Option<&str>> {
    let rest = ["/usr/bin", "/bin"]
        .iter()
        .find_map(|prefix| value.strip_prefix(prefix))?;
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() {
        return Some(None);
    }
    let name = rest.strip_prefix('/')?;
    let plain = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'));
    (plain && !name.starts_with('.') && name.len() <= 255).then_some(Some(name))
}

/// Whether `value` lists the program folder below `root` or a program file in
/// it. Git Bash adds `.exe` to a program name it cannot find as spelled.
fn lists_program(value: &str, root: &Path) -> bool {
    let Some(operand) = program_operand(value) else {
        return false;
    };
    let folder = root.join("usr").join("bin");
    if !std::fs::symlink_metadata(&folder).is_ok_and(|metadata| metadata.is_dir()) {
        return false;
    }
    let Some(name) = operand else {
        return true;
    };
    [folder.join(name), folder.join(format!("{name}.exe"))]
        .iter()
        .find_map(|path| std::fs::symlink_metadata(path).ok())
        .is_some_and(|metadata| metadata.is_file())
}

/// The Git Bash install whose `usr\bin` holds the first `ls` on `PATH`. The
/// folder must also hold the MSYS runtime, so an `ls` from another toolset,
/// which would read `/usr/bin` as a folder at the drive root, does not count.
fn git_bash_root(search_path: &std::ffi::OsStr) -> Option<PathBuf> {
    // The shell runs the first `ls` on `PATH`, relative entry or not, so
    // that entry decides; a relative one could name a workspace program.
    let folder = std::env::split_paths(search_path)
        .find(|entry| {
            ["ls.exe", "ls"]
                .iter()
                .any(|name| entry.join(name).is_file())
        })
        .filter(|entry| entry.is_absolute())?;
    let bin = folder.file_name()?.to_str()?;
    let usr = folder.parent()?;
    let usr_name = usr.file_name()?.to_str()?;
    if !bin.eq_ignore_ascii_case("bin")
        || !usr_name.eq_ignore_ascii_case("usr")
        || !folder.join("msys-2.0.dll").is_file()
    {
        return None;
    }
    usr.parent().map(Path::to_path_buf)
}

/// A non-recursive listing operand that names Git Bash's program folder or a
/// program in it. Only Windows reads these words through Git Bash's mounts.
pub(super) fn git_bash_program_listing_operand(value: &str) -> bool {
    if !cfg!(windows) || program_operand(value).is_none() {
        return false;
    }
    std::env::var_os("PATH")
        .and_then(|search_path| git_bash_root(&search_path))
        .is_some_and(|root| lists_program(value, &root))
}

#[cfg(test)]
#[path = "git_bash_programs_tests.rs"]
mod tests;
