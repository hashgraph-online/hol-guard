//! Counts a system subtree before the walk reads the identity of its files.
use super::BoundaryResult as Result;
use nix::dir::{Dir, Type};
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;
use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Whether the walk would visit more than `limit` entries below `folder`, which
/// is open as `root`. `skipped` names the folders the walk does not enter.
///
/// This only decides that a subtree is dropped, which grants less. Anything it
/// cannot read answers `false`, and the walk then meets the same folder with its
/// own checks and its own limit.
pub(super) fn exceeds(
    root: &File,
    folder: &Path,
    limit: usize,
    deadline: Instant,
    skipped: impl Fn(&Path, &str) -> bool,
) -> Result<bool> {
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut pending = vec![PathBuf::from(".")];
    let mut seen = 0usize;
    while let Some(below) = pending.pop() {
        super::index_snapshot::check(deadline)?;
        let Ok(mut directory) = Dir::openat(root, &below, flags, Mode::empty()) else {
            return Ok(false);
        };
        for entry in directory.iter() {
            super::index_snapshot::check(deadline)?;
            let Ok(entry) = entry else {
                return Ok(false);
            };
            let name = entry.file_name();
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                continue;
            }
            seen += 1;
            if seen > limit {
                return Ok(true);
            }
            match entry.file_type() {
                Some(Type::Directory) => {}
                Some(_) => continue,
                None => return Ok(false),
            }
            let path = below.join(OsStr::from_bytes(name.to_bytes()));
            // The walk leaves out a folder whose name it cannot represent.
            if name
                .to_str()
                .is_ok_and(|text| !skipped(&folder.join(&path), text))
            {
                pending.push(path);
            }
        }
    }
    super::index_snapshot::check(deadline)?;
    Ok(false)
}

#[cfg(test)]
#[path = "subtree_size_tests.rs"]
mod tests;
