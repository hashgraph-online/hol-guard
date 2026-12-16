//! The paths a Linux workspace run's overlay would change, as the copy back
//! reads them.
//!
//! The undo journal keeps each path's current state before the copy back
//! runs. It reads the upper layer through the same walk the copy back uses,
//! so the journal and the copy back cannot disagree about what changes.

use std::path::{Path, PathBuf};

use super::workspace_overlay::{changes, Kind};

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
