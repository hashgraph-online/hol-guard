//! The entries of one folder after another, for the walk in `walk.rs`.
//!
//! The ordinary listing gives names and kinds, and what else the search needs
//! to know of a file costs one more call each. In a project of several
//! hundred thousand files nearly all the time goes to those calls. macOS can
//! hand over a batch of names together with every file's identity and link
//! count, so there a folder is read that way first. One that cannot be is
//! read the ordinary way, and answers as it always did.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use super::FileId;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    File,
    Folder,
    Link,
    Other,
}

impl From<std::fs::FileType> for Kind {
    fn from(kind: std::fs::FileType) -> Self {
        if kind.is_dir() {
            Self::Folder
        } else if kind.is_file() {
            Self::File
        } else if kind.is_symlink() {
            Self::Link
        } else {
            Self::Other
        }
    }
}

/// One listed entry. Each is read and dropped before the next, so its size
/// never adds up.
#[cfg_attr(target_os = "macos", allow(clippy::large_enum_variant))]
pub(super) enum Listed {
    Entry(std::fs::DirEntry),
    #[cfg(target_os = "macos")]
    Batched {
        path: PathBuf,
        name: OsString,
        kind: Option<Kind>,
        single: Option<FileId>,
    },
}

impl Listed {
    pub(super) fn name(&self) -> OsString {
        match self {
            Self::Entry(entry) => entry.file_name(),
            #[cfg(target_os = "macos")]
            Self::Batched { name, .. } => name.clone(),
        }
    }

    pub(super) fn path(&self) -> PathBuf {
        match self {
            Self::Entry(entry) => entry.path(),
            #[cfg(target_os = "macos")]
            Self::Batched { path, .. } => path.clone(),
        }
    }

    pub(super) fn kind(&self) -> io::Result<Kind> {
        match self {
            Self::Entry(entry) => entry.file_type().map(Kind::from),
            #[cfg(target_os = "macos")]
            Self::Batched { path, kind, .. } => match kind {
                Some(kind) => Ok(*kind),
                None => std::fs::symlink_metadata(path).map(|found| found.file_type().into()),
            },
        }
    }

    /// The entry's own metadata, read now.
    pub(super) fn metadata(&self) -> io::Result<std::fs::Metadata> {
        match self {
            Self::Entry(entry) => entry.metadata(),
            #[cfg(target_os = "macos")]
            Self::Batched { path, .. } => std::fs::symlink_metadata(path),
        }
    }
}

/// Lists one folder at a time.
#[derive(Default)]
pub(super) struct Lister {
    ordinary: Option<std::fs::ReadDir>,
    #[cfg(target_os = "macos")]
    batches: batches::Batches,
}

impl Lister {
    /// Begins to list `directory`, and forgets the one before.
    pub(super) fn open(&mut self, directory: &Path) -> io::Result<()> {
        self.ordinary = None;
        #[cfg(target_os = "macos")]
        if self.batches.open(directory) {
            return Ok(());
        }
        self.ordinary = Some(std::fs::read_dir(directory)?);
        Ok(())
    }

    /// Goes on with a folder that was opened ahead of its turn. Says no when
    /// `directory` is not that folder any more, or its names changed since:
    /// then it must be opened now.
    #[cfg(target_os = "macos")]
    pub(super) fn resume(&mut self, directory: &Path, opened: guard_folder_read::Opened) -> bool {
        self.ordinary = None;
        self.batches.resume(directory, opened)
    }

    /// The identity of a regular file that has this one name, for the entry
    /// listed last. `None` says nothing: such an entry must be read. So must
    /// every entry left once a name in the folder came or went, since what
    /// the listing said may then be true of a file that is gone.
    pub(super) fn single(&self, entry: &Listed) -> Option<FileId> {
        match entry {
            Listed::Entry(_) => None,
            #[cfg(target_os = "macos")]
            Listed::Batched { single, .. } => single.filter(|_| self.batches.current()),
        }
    }

    /// The next entry of the open folder. An error ends the listing.
    pub(super) fn next_entry(&mut self) -> Option<io::Result<Listed>> {
        if let Some(ordinary) = self.ordinary.as_mut() {
            return ordinary.next().map(|entry| entry.map(Listed::Entry));
        }
        #[cfg(target_os = "macos")]
        {
            self.batches.next_entry()
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }
}

#[cfg(target_os = "macos")]
mod batches {
    use std::io;
    use std::path::{Path, PathBuf};

    use guard_folder_read::{Entry, Folder, Opened, Reader};

    use super::{Kind, Listed};

    #[derive(Default)]
    pub(super) struct Batches {
        reader: Reader,
        folder: Option<Folder>,
        directory: PathBuf,
        batch: std::vec::IntoIter<Entry>,
    }

    impl Batches {
        /// Whether `directory` can be read this way: its first batch was.
        pub(super) fn open(&mut self, directory: &Path) -> bool {
            self.folder = None;
            self.batch = Vec::new().into_iter();
            let Some(opened) = Opened::read(&mut self.reader, directory) else {
                return false;
            };
            self.start(directory, opened.into_parts());
            true
        }

        pub(super) fn resume(&mut self, directory: &Path, opened: Opened) -> bool {
            let Some(parts) = opened.unchanged_at(directory) else {
                return false;
            };
            self.start(directory, parts);
            true
        }

        fn start(&mut self, directory: &Path, (folder, batch): (Folder, Vec<Entry>)) {
            self.batch = batch.into_iter();
            self.folder = Some(folder);
            self.directory = directory.to_path_buf();
        }

        /// Whether the folder still holds the names it held when it was opened.
        pub(super) fn current(&self) -> bool {
            self.folder.as_ref().is_some_and(|folder| !folder.changed())
        }

        pub(super) fn next_entry(&mut self) -> Option<io::Result<Listed>> {
            if self.batch.as_slice().is_empty() {
                match self.reader.next_batch(self.folder.as_ref()?) {
                    Ok(batch) => self.batch = batch.into_iter(),
                    Err(error) => {
                        self.folder = None;
                        return Some(Err(error));
                    }
                }
            }
            let entry = self.batch.next()?;
            Some(Ok(Listed::Batched {
                path: self.directory.join(&entry.name),
                name: entry.name,
                kind: entry.kind.map(|kind| match kind {
                    guard_folder_read::Kind::File => Kind::File,
                    guard_folder_read::Kind::Folder => Kind::Folder,
                    guard_folder_read::Kind::Link => Kind::Link,
                    guard_folder_read::Kind::Other => Kind::Other,
                }),
                single: entry
                    .identity
                    .filter(|file| file.links == 1)
                    .map(|file| (file.device, file.inode)),
            }))
        }
    }
}

#[cfg(test)]
#[path = "workspace_profile_links_listing_tests.rs"]
mod tests;
