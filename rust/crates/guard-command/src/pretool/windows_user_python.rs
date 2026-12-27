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

use crate::runtime_read_paths::canonicalize_text;
use std::io::Read;
use std::path::{Component, Path, PathBuf, Prefix};

/// An installation's root holds a dozen or two entries. One with more is not
/// searched to the end and is not taken for one.
const ROOT_ENTRIES_MAX: usize = 4096;

/// `python.exe` only starts the interpreter library and is far smaller.
const PROGRAM_MAX_BYTES: u64 = 8 * 1024 * 1024;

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
    canonicalize_text(path)
        .ok()
        .filter(|path| local_absolute(path))
}

/// Whether two paths have the same parts, whatever their case.
fn same_spelling(left: &Path, right: &Path) -> bool {
    left.components().count() == right.components().count()
        && left
            .components()
            .zip(right.components())
            .all(|(left, right)| left.as_os_str().eq_ignore_ascii_case(right.as_os_str()))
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

/// Whether the program at `python` starts the interpreter `library`: its
/// import table spells the name. After a half-finished upgrade the library
/// beside it can be of another release, and nothing starts.
fn starts(python: &Path, library: &str) -> bool {
    let mut program = Vec::new();
    std::fs::File::open(python)
        .and_then(|file| file.take(PROGRAM_MAX_BYTES + 1).read_to_end(&mut program))
        .is_ok_and(|read| read as u64 <= PROGRAM_MAX_BYTES)
        && program
            .windows(library.len())
            .any(|name| name.eq_ignore_ascii_case(library.as_bytes()))
}

/// Whether `root` is outside the folder that holds the users' profiles, or
/// inside the profile at `home`. A project names its own base Python, and
/// must not have another account's copied for it to read.
fn no_other_profile(root: &Path, home: &Path) -> bool {
    root.starts_with(home)
        || !home
            .parent()
            .is_some_and(|profiles| root.starts_with(profiles))
}

/// The root of the installation `python` belongs to, when it is a Python
/// distribution's own program: `python.exe` beside the interpreter library
/// it starts and over the standard library.
///
/// A shim, a store alias and a virtual environment's launcher have neither. A
/// conda environment is refused because its programs load libraries from
/// folders a copy leaves out, and an installation with a `._pth` file because
/// that file decides what it imports. So is a root that touches `workspace`,
/// which would make the run's own files part of its interpreter, one that
/// holds `home`, and one in another account's profile.
pub fn distribution_root(python: &Path, workspace: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let python = resolved(python).filter(|path| path.is_file())?;
    if !python.file_name()?.eq_ignore_ascii_case("python.exe") {
        return None;
    }
    let root = python.parent()?;
    // Python needs its codecs before it runs a line of any program. A copy
    // follows no link, so a library reached through one is missing from it.
    let whole = ["os.py", "encodings/__init__.py"].iter().all(|module| {
        let named = root.join("Lib").join(module);
        resolved(&named).is_some_and(|path| path.is_file() && same_spelling(&path, &named))
    });
    if !whole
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
        let home = resolved(home)?;
        if home.starts_with(root) || !no_other_profile(root, &home) {
            return None;
        }
    }
    let mut started = false;
    for (index, entry) in std::fs::read_dir(root).ok()?.enumerate() {
        if index == ROOT_ENTRIES_MAX {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.to_ascii_lowercase().ends_with("._pth") {
            return None;
        }
        started |= interpreter_library(name)
            && entry.file_type().is_ok_and(|kind| kind.is_file())
            && starts(&python, name);
    }
    started.then(|| root.to_path_buf())
}

#[cfg(test)]
#[path = "windows_user_python_tests.rs"]
mod tests;
