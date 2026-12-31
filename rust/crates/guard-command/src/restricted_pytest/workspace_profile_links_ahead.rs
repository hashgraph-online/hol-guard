//! Which folder the walk in `walk.rs` lists next.
//!
//! Half of a large search goes to waiting for the system to open folders and
//! list them. macOS does that faster for a few threads at once, so once a
//! search has proven large, helpers open folders and read their first entries
//! ahead of the walk. The walk alone still looks at every entry, counts them
//! and keeps the time, so what refuses a search does not depend on helpers.
//!
//! A folder opened ahead is used only if it is still at its path with the
//! names it had. Otherwise, or if a helper could not read it, the walk opens
//! it itself as if there were no helpers. A file that gains a second name in
//! another folder does not change this one. That goes unseen just as it does
//! right after the file's turn, and only for ordinary files: one with a
//! protected or credential name is always read anew in its turn.

use std::io;
use std::path::PathBuf;

#[cfg(target_os = "macos")]
use guard_folder_read::Ahead;

use super::listing::Lister;

/// A folder the walk has yet to list.
pub(super) struct Folder {
    pub(super) directory: PathBuf,
    /// Its path below the root of the walk.
    pub(super) relative: String,
    pub(super) package: bool,
}

#[cfg(target_os = "macos")]
impl Folder {
    fn split(self) -> (PathBuf, (String, bool)) {
        (self.directory, (self.relative, self.package))
    }
}

/// The folders still to be listed. The one found last comes first, unless
/// helpers have another one ready.
pub(super) struct Folders {
    pending: Vec<Folder>,
    #[cfg(target_os = "macos")]
    helpers: Option<Ahead<(String, bool)>>,
}

impl Folders {
    pub(super) fn new(root: Folder) -> Self {
        Self {
            pending: vec![root],
            #[cfg(target_os = "macos")]
            helpers: None,
        }
    }

    pub(super) fn push(&mut self, folder: Folder) {
        #[cfg(target_os = "macos")]
        if let Some(helpers) = &self.helpers {
            let (directory, note) = folder.split();
            helpers.push(directory, note);
            return;
        }
        self.pending.push(folder);
    }

    /// The next folder, opened in `lister`, or why it could not be. `listed`
    /// is how many entries the walk has met so far.
    pub(super) fn next(
        &mut self,
        lister: &mut Lister,
        listed: usize,
    ) -> Option<(Folder, io::Result<()>)> {
        #[cfg(target_os = "macos")]
        {
            if self.helpers.is_none() && listed >= helped_from() {
                let pending = std::mem::take(&mut self.pending).into_iter();
                self.helpers = Some(Ahead::start(pending.map(Folder::split).collect()));
            }
            if let Some(helpers) = &self.helpers {
                let (directory, (relative, package), opened) = helpers.next_folder()?;
                let resumed = opened.is_some_and(|opened| lister.resume(&directory, opened));
                let opened = if resumed {
                    Ok(())
                } else {
                    lister.open(&directory)
                };
                let folder = Folder {
                    directory,
                    relative,
                    package,
                };
                return Some((folder, opened));
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = listed;
        let folder = self.pending.pop()?;
        let opened = lister.open(&folder.directory);
        Some((folder, opened))
    }
}

/// How many entries a walk meets before it takes helpers. A small project is
/// listed before they could start.
#[cfg(target_os = "macos")]
fn helped_from() -> usize {
    #[cfg(test)]
    if let Some(from) = tests::from() {
        return from;
    }
    2_000
}

#[cfg(test)]
#[path = "workspace_profile_links_ahead_tests.rs"]
mod tests;
