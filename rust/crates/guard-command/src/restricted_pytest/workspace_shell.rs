//! The shell a workspace box, and a step Guard proved for the host, reads the
//! approved text with.
//!
//! Guard's own reading of a command is bash's. On macOS `/bin/sh` is bash in
//! POSIX mode. On Linux `/bin/sh` is often dash, which takes another branch at
//! `[[ … ]]` and stops at an array, so there the text goes to bash in the same
//! mode. POSIX mode also keeps bash from running the file `BASH_ENV` names. A
//! Linux host with no such bash has no workspace sandbox (`BoxOutage`).

use super::validation::trusted_backend_executable;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The words before the text, one spelling a line, in the order tried.
#[cfg(target_os = "linux")]
const SHELLS: [&[&str]; 2] = [
    &["/bin/bash", "--posix", "-c"],
    &["/usr/bin/bash", "--posix", "-c"],
];

/// The words the box puts before the text; `None` where a Linux host has no
/// bash that only root can change. Read once per process.
pub fn workspace_shell() -> Option<&'static [&'static str]> {
    static SHELL: OnceLock<Option<&'static [&'static str]>> = OnceLock::new();
    *SHELL.get_or_init(|| choose(trusted_backend_executable))
}

#[cfg(target_os = "linux")]
fn choose(trusted: impl Fn(&Path) -> Option<PathBuf>) -> Option<&'static [&'static str]> {
    SHELLS
        .into_iter()
        .find(|words| trusted(Path::new(words[0])).is_some())
}

#[cfg(not(target_os = "linux"))]
fn choose(_trusted: impl Fn(&Path) -> Option<PathBuf>) -> Option<&'static [&'static str]> {
    Some(&["/bin/sh", "-c"])
}

/// The whole argv that runs `text`.
pub fn workspace_shell_argv(text: &str) -> Option<Vec<String>> {
    let words = workspace_shell()?;
    Some(
        words
            .iter()
            .chain([&text])
            .map(|word| (*word).to_owned())
            .collect(),
    )
}

/// The text `argv` runs, when it is exactly what `workspace_shell_argv` gives.
pub fn workspace_shell_script(argv: &[String]) -> Option<&str> {
    let (script, words) = argv.split_last()?;
    (words == workspace_shell()?).then_some(script)
}

/// Whether some bash is there, trusted or not. Only a status asks.
#[cfg(target_os = "linux")]
pub(super) fn any_shell_present() -> bool {
    SHELLS
        .iter()
        .any(|words| Path::new(words[0]).symlink_metadata().is_ok())
}

/// Whether bash would take `name` from the environment as a function or as
/// options. dash took neither, so a host step on Linux drops them: an exported
/// function named `git` would stand in for the Git that Guard judged.
pub fn changes_the_shell(name: &str) -> bool {
    cfg!(target_os = "linux")
        && (name.starts_with("BASH_FUNC_") || matches!(name, "SHELLOPTS" | "BASHOPTS"))
}

#[cfg(test)]
#[path = "workspace_shell_tests.rs"]
mod tests;
