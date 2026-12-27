//! The paths a Linux workspace run's overlay would change, as the copy back
//! reads them.
//!
//! The undo journal keeps each path's current state before the copy back
//! runs. It reads the upper layer through the same walk the copy back uses,
//! so the journal and the copy back cannot disagree about what changes.

use std::path::{Path, PathBuf};

use super::workspace_overlay::{changes, Kind};

/// `path` lowercased, for comparisons that hold on a case-insensitive disk.
pub(super) fn folded(path: &Path) -> PathBuf {
    PathBuf::from(path.to_string_lossy().to_lowercase())
}

/// Whether `workspace` is on a disk that folds case: the same directory
/// answers to its path with every letter's case flipped. A path with no
/// letters cannot tell, so it is read as folding, the stricter reading.
#[cfg(not(unix))]
pub(super) fn folds_case(_workspace: &Path) -> bool {
    true
}

#[cfg(unix)]
pub(super) fn folds_case(workspace: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let text = workspace.to_string_lossy();
    let flipped: String = text
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    if flipped == text {
        return true;
    }
    match (std::fs::metadata(workspace), std::fs::metadata(&flipped)) {
        (Ok(named), Ok(other)) => named.dev() == other.dev() && named.ino() == other.ino(),
        _ => false,
    }
}

/// Copy `source` into `output` and return the hex SHA-256 of the bytes
/// written, so the caller records exactly what it installed.
pub(super) fn copy_hashing(
    mut source: &std::fs::File,
    output: &mut std::fs::File,
) -> std::io::Result<String> {
    use sha2::Digest;
    use std::io::{Read, Write};
    let mut hasher = sha2::Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }
        hasher.update(&buffer[..read]);
        output.write_all(&buffer[..read])?;
    }
}

/// One path the overlay changes, relative to the root it is applied to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayChange {
    pub path: PathBuf,
    /// The change deletes, replaces or hides everything at and below the
    /// path. Only a directory copied up to hold changed children leaves its
    /// old entries in place.
    pub whole: bool,
}

/// Every path the upper layer at `upper` changes under `root`, parents before
/// children, or `None` when the layer holds an entry the copy back refuses.
pub fn overlay_changes(upper: &Path, root: &Path) -> Option<Vec<OverlayChange>> {
    let listed = changes(upper, root).ok()?;
    Some(
        listed
            .into_iter()
            .map(|change| OverlayChange {
                whole: change.kind != Kind::Directory,
                path: change.relative,
            })
            .collect(),
    )
}

/// Opens the regular file at `relative` below `root` for reading, following
/// no symlink at any component and never blocking on a special file. A
/// session envelope keeps writing its upper layer while a sync reads it, so a
/// directory or file there can turn into a link to a host path between the
/// check and the copy; each component is opened relative to its parent's
/// handle, so the copy reads only what is really inside the layer.
pub(super) fn open_beneath(root: &Path, relative: &Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags};
    use std::path::Component;
    let directory = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidInput);
    let mut parent = rustix::fs::open(root, directory, Mode::empty())?;
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(invalid());
        };
        if components.peek().is_some() {
            parent = rustix::fs::openat(&parent, name, directory, Mode::empty())?;
            continue;
        }
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = std::fs::File::from(rustix::fs::openat(&parent, name, flags, Mode::empty())?);
        return if file.metadata()?.is_file() {
            Ok(file)
        } else {
            Err(invalid())
        };
    }
    Err(invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn lists_new_files_and_copied_up_directories() {
        let upper = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("src")).unwrap();
        fs::create_dir(upper.path().join("src")).unwrap();
        fs::write(upper.path().join("src/new.txt"), b"new").unwrap();
        fs::create_dir(upper.path().join("fresh")).unwrap();
        let listed = overlay_changes(upper.path(), root.path()).unwrap();
        let entry = |path: &str, whole: bool| OverlayChange {
            path: PathBuf::from(path),
            whole,
        };
        assert_eq!(
            listed,
            vec![
                entry("fresh", true),
                entry("src", false),
                entry("src/new.txt", true),
            ]
        );
    }
}
