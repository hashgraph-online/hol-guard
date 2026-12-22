//! What is bound at each granted path: the path itself, or the private copy
//! the launch made of it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::masks::{credential_masks, Unreadable};

#[derive(Default, Deserialize)]
#[serde(transparent)]
pub(super) struct Sources(BTreeMap<PathBuf, PathBuf>);

impl Sources {
    /// Whether `path` is shown from a copy.
    pub(super) fn copied(&self, path: &Path) -> bool {
        self.0.contains_key(path)
    }

    pub(super) fn source<'a>(&'a self, path: &'a Path) -> &'a Path {
        self.0.get(path).map_or(path, PathBuf::as_path)
    }

    /// The read-only bind that shows `path` in the box.
    pub(super) fn bind(&self, path: &Path) -> [String; 3] {
        [
            "--ro-bind".to_owned(),
            self.source(path).to_string_lossy().into_owned(),
            path.to_string_lossy().into_owned(),
        ]
    }

    /// The credential files of the folder shown at `root`, named where the box
    /// sees them.
    pub(super) fn masks(&self, root: &Path) -> Option<Vec<(PathBuf, bool)>> {
        let source = self.source(root);
        credential_masks(source, Unreadable::Hide)?
            .into_iter()
            .map(|(path, directory)| {
                let below = path.strip_prefix(source).ok()?;
                let seen = if below.as_os_str().is_empty() {
                    root.to_path_buf()
                } else {
                    root.join(below)
                };
                Some((seen, directory))
            })
            .collect()
    }
}

#[cfg(test)]
#[path = "workspace_linux_sources_tests.rs"]
mod tests;
