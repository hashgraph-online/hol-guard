//! Compiled modules a sealed system Python loads from outside its own image.
//!
//! The box mounts everything `noexec` and re-admits only inspected images. A
//! `/usr/bin` interpreter has no runtime root of its own, so without these
//! folders `import _decimal` fails to map. Nothing here reads the workspace:
//! the version comes from the resolved binary's own name.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MAX_ENTRIES: usize = 20_000;

pub(super) fn roots(executable: &Path) -> Vec<PathBuf> {
    match executable.canonicalize() {
        Ok(real) => roots_under(&real, Path::new("/"), 0),
        Err(_) => Vec::new(),
    }
}

fn roots_under(real: &Path, system: &Path, owner: u32) -> Vec<PathBuf> {
    let sealed = ["usr/bin", "bin"]
        .iter()
        .any(|folder| real.parent() == Some(system.join(folder).as_path()));
    let Some(version) = real
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("python"))
    else {
        return Vec::new();
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if !sealed
        || !version
            .split_once('.')
            .is_some_and(|(major, minor)| major == "3" && digits(minor))
    {
        return Vec::new();
    }
    let library = format!("python{version}");
    [
        format!("usr/lib/{library}/lib-dynload"),
        format!("usr/lib64/{library}/lib-dynload"),
        // Where the distribution's own packages live, compiled ones included.
        "usr/lib/python3/dist-packages".to_string(),
    ]
    .iter()
    .map(|folder| system.join(folder))
    .filter(|folder| only_owner_can_change(folder, system, owner))
    .collect()
}

/// `folder` and every folder up to `top` are real folders, and they and every
/// entry below belong to `owner` with no group or other write. One entry that
/// fails refuses the whole folder.
fn only_owner_can_change(folder: &Path, top: &Path, owner: u32) -> bool {
    let sealed = |metadata: &std::fs::Metadata| {
        // A link's own mode bits mean nothing; its owner and folder decide.
        metadata.uid() == owner && (metadata.is_symlink() || metadata.mode() & 0o022 == 0)
    };
    for ancestor in folder.ancestors() {
        if !std::fs::symlink_metadata(ancestor)
            .is_ok_and(|metadata| metadata.is_dir() && sealed(&metadata))
        {
            return false;
        }
        if ancestor == top {
            break;
        }
    }
    let mut pending = vec![folder.to_path_buf()];
    let mut seen = 0;
    while let Some(current) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            return false;
        };
        for entry in entries {
            seen += 1;
            // `DirEntry::metadata` does not follow links.
            let Ok((path, metadata)) =
                entry.and_then(|entry| entry.metadata().map(|metadata| (entry.path(), metadata)))
            else {
                return false;
            };
            if seen > MAX_ENTRIES || !sealed(&metadata) {
                return false;
            }
            if metadata.is_dir() {
                pending.push(path);
            }
        }
    }
    true
}

#[cfg(test)]
#[path = "system_python_modules_tests.rs"]
mod tests;
