//! A Python installed for one user on Windows, which the sandbox starts from a
//! private copy.
//!
//! The AppContainer a contained run starts in reads an all-users install in
//! place and nothing of the user profile. A Python under the profile is copied
//! beside the run instead, so what is copied has to be an installation and not
//! merely a folder with a `python.exe` in it. The hook and the runner ask this
//! one question, so the hook never hands over a run the runner refuses.

// Only Windows asks; tests run it on every host.
#![cfg_attr(not(windows), allow(dead_code))]

use crate::runtime_read_paths::strip_verbatim_prefix;
use std::path::{Component, Path, PathBuf, Prefix};

/// An installation's root holds a dozen or two entries. One with more is not
/// searched to the end and is not taken for one.
const ROOT_ENTRIES_MAX: usize = 4096;

/// Whether `path` is an absolute path on a local drive, read without touching
/// the filesystem: a UNC share, a device namespace or a relative path is not.
pub(super) fn local_absolute(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    match path.components().next() {
        Some(Component::Prefix(prefix)) => {
            matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        }
        // Hosts without drive prefixes start an absolute path at the root.
        Some(Component::RootDir) => !cfg!(windows),
        _ => false,
    }
}

/// `path` with its links resolved, spelled with a drive letter.
fn resolved(path: &Path) -> Option<PathBuf> {
    path.canonicalize()
        .ok()
        .map(strip_verbatim_prefix)
        .filter(|path| local_absolute(path))
}

/// Whether `name` is an interpreter library: `python312.dll`, or
/// `python313t.dll` for a free-threaded build. `python3.dll` only forwards to
/// one of them.
fn interpreter_library(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.strip_prefix("python3")
        .and_then(|rest| rest.strip_suffix(".dll"))
        .map(|minor| minor.strip_suffix('t').unwrap_or(minor))
        .is_some_and(|minor| !minor.is_empty() && minor.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The root of the installation `python` belongs to, when it is a Python
/// distribution's own program: `python.exe` beside the interpreter library
/// and over the standard library.
///
/// A shim, a store alias and a virtual environment's launcher have neither. A
/// conda environment is refused because its programs load libraries from
/// folders a copy leaves out. So is a root that touches `workspace`, which
/// would make the run's own files part of its interpreter, and one that holds
/// `home`.
pub fn distribution_root(python: &Path, workspace: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let python = resolved(python).filter(|path| path.is_file())?;
    if !python.file_name()?.eq_ignore_ascii_case("python.exe") {
        return None;
    }
    let root = python.parent()?;
    let library = resolved(&root.join("Lib").join("os.py")).filter(|path| path.is_file())?;
    if !library.starts_with(root)
        || root.join("conda-meta").exists()
        || root.join("pyvenv.cfg").exists()
        || root.parent()?.join("pyvenv.cfg").exists()
    {
        return None;
    }
    let workspace = resolved(workspace)?;
    if root.starts_with(&workspace) || workspace.starts_with(root) {
        return None;
    }
    if let Some(home) = home {
        if resolved(home)?.starts_with(root) {
            return None;
        }
    }
    std::fs::read_dir(root)
        .ok()?
        .take(ROOT_ENTRIES_MAX)
        .flatten()
        .any(|entry| {
            entry.file_name().to_str().is_some_and(interpreter_library)
                && entry.file_type().is_ok_and(|kind| kind.is_file())
        })
        .then(|| root.to_path_buf())
}

#[cfg(test)]
#[path = "windows_user_python_tests.rs"]
mod tests;
