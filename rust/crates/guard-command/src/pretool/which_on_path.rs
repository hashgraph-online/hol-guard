//! `which NAME` on Windows, for a name a `PATH` directory holds as a program.
//!
//! zsh's builtin `which` prints a function body or an alias expansion, and a
//! hook cannot prove which shell a Windows harness started (Git Bash, MSYS2
//! and Cygwin all run there). A plain name that no `PATH` directory holds is
//! therefore kept at review: in zsh it may be answered from a session
//! definition. A name that resolves to a program on the session's `PATH` is
//! answered with that program's path in every shell unless a session
//! definition shadows it, the same residual the macOS and Linux workspace
//! sandbox accepts for its own lookups (`workspace_contained_lookups`). On
//! Windows no sandboxed shell answers the lookup, so the program check is
//! made here instead.

use std::cell::RefCell;
#[cfg(windows)]
use std::path::Path;

thread_local! {
    /// The stamped session `PATH` while an evaluation with a stamped
    /// execution environment runs; `None` outside one.
    static SESSION_PATH: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Resolves lookups against the stamped `PATH` until the guard drops. A
/// nested scope restores the outer one.
pub(super) fn session_scope(
    environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> SessionScope {
    let stamped = environment
        .filter(|environment| environment.has_valid_shape())
        .map(|environment| environment.path.clone());
    SessionScope(SESSION_PATH.with(|cell| cell.replace(stamped)))
}

/// The stamped session `PATH` of the evaluation running on this thread.
pub(super) fn session_path() -> Option<String> {
    SESSION_PATH.with(|cell| cell.borrow().clone())
}

#[must_use]
pub(super) struct SessionScope(Option<String>);

impl Drop for SessionScope {
    fn drop(&mut self) {
        let outer = self.0.take();
        let _ = SESSION_PATH.try_with(|cell| cell.replace(outer));
    }
}

/// Program suffixes Windows tries for a bare name. A fixed list rather than
/// the caller's `PATHEXT`, so a widened `PATHEXT` cannot turn a script or
/// document into a "program" this proof trusts.
#[cfg(windows)]
const PROGRAM_SUFFIXES: &[&str] = &[".exe", ".com", ".bat", ".cmd"];

/// Whether `which` with these arguments only prints program paths: bare
/// names, at most the `-a` flag, and every name a program in a `PATH`
/// directory. Always false off Windows, where the workspace sandbox answers
/// the lookup instead.
pub(super) fn program_lookup(arguments: &[String], plain_name: fn(&str) -> bool) -> bool {
    #[cfg(windows)]
    {
        let Some(path) = SESSION_PATH
            .with(|cell| cell.borrow().clone())
            .or_else(|| std::env::var("PATH").ok())
        else {
            return false;
        };
        program_lookup_on(arguments, plain_name, &path)
    }
    #[cfg(not(windows))]
    {
        let _ = (arguments, plain_name);
        false
    }
}

#[cfg(windows)]
fn program_lookup_on(arguments: &[String], plain_name: fn(&str) -> bool, path: &str) -> bool {
    let mut names = 0;
    let mut options = true;
    for argument in arguments {
        if options && argument == "--" {
            options = false;
        } else if options && argument == "-a" {
        } else if plain_name(argument) && on_path(argument, path) {
            options = false;
            names += 1;
        } else {
            return false;
        }
    }
    names > 0
}

/// A program file of that name in an absolute `PATH` directory, written with
/// one of the fixed program suffixes or reached by appending one.
#[cfg(windows)]
fn on_path(name: &str, path: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let suffixed = PROGRAM_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix));
    std::env::split_paths(path)
        .filter(|directory| directory.is_absolute())
        .any(|directory| {
            if suffixed {
                return program_file(&directory.join(name));
            }
            PROGRAM_SUFFIXES
                .iter()
                .any(|suffix| program_file(&directory.join(format!("{name}{suffix}"))))
        })
}

#[cfg(windows)]
fn program_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}

#[cfg(test)]
#[cfg(windows)]
#[path = "which_on_path_tests.rs"]
mod tests;
