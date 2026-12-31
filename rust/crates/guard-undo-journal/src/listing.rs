//! What a walk learns of each entry of a directory.
//!
//! The ordinary way lists the names and then looks at each entry with a call
//! of its own. A repository can hold a hundred thousand loose objects, and
//! once the system's cache of files is full those calls take longer than the
//! whole time a snapshot has. macOS can hand over a batch of names together
//! with what each regular file is, so there a directory is read that way
//! first. One that cannot be is read the ordinary way.
//!
//! Both ways read through the directory's descriptor and never follow a link.

use std::os::fd::{BorrowedFd, OwnedFd};

use nix::sys::stat::FileStat;

use crate::at::{self, Kind};
use crate::capture::Deadline;
use crate::Result;

/// What an entry was when it was looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Seen {
    pub(crate) kind: Kind,
    pub(crate) ino: u64,
    pub(crate) ctime: (i64, i64),
    /// The permission bits.
    pub(crate) mode: u32,
    pub(crate) len: u64,
    /// Whether the file has a second name.
    pub(crate) shared: bool,
}

impl Seen {
    pub(crate) fn of(stat: &FileStat) -> Seen {
        Seen {
            kind: at::kind(stat),
            ino: stat.st_ino,
            ctime: (stat.st_ctime, stat.st_ctime_nsec),
            mode: at::mode(stat),
            len: u64::try_from(stat.st_size).unwrap_or(0),
            shared: stat.st_nlink > 1,
        }
    }
}

/// One entry of a directory.
#[derive(Debug)]
pub(crate) struct Listed {
    pub(crate) name: Vec<u8>,
    /// What the listing itself said, for regular files only. A directory may
    /// have another volume mounted on it, which only a look at it shows.
    pub(crate) seen: Option<Seen>,
}

impl Listed {
    /// What the entry is: as the listing said, or else looked at now. `None`
    /// when it is gone.
    pub(crate) fn look(&self, dir: BorrowedFd<'_>) -> nix::Result<Option<Seen>> {
        match self.seen {
            Some(seen) => Ok(Some(seen)),
            None => look(dir, &self.name),
        }
    }
}

/// What the entry `leaf` of `dir` is now.
pub(crate) fn look(dir: BorrowedFd<'_>, leaf: &[u8]) -> nix::Result<Option<Seen>> {
    Ok(at::stat(dir, leaf)?.as_ref().map(Seen::of))
}

/// Every entry of `dir`, in name order. One directory can hold more than there
/// is time for, so reading it stops as soon as `deadline` is over.
pub(crate) fn entries(dir: &OwnedFd, deadline: Option<Deadline>) -> Result<Vec<Listed>> {
    #[cfg(target_os = "macos")]
    if let Some(mut found) = batched(dir, deadline)? {
        found.sort_by(|one, other| one.name.cmp(&other.name));
        return Ok(found);
    }
    let names = crate::capture::list_within(dir, deadline)?;
    Ok(names
        .into_iter()
        .map(|name| Listed { name, seen: None })
        .collect())
}

/// `None` when any part of the directory cannot be read this way.
#[cfg(target_os = "macos")]
fn batched(dir: &OwnedFd, deadline: Option<Deadline>) -> Result<Option<Vec<Listed>>> {
    use std::os::fd::AsFd;
    use std::os::unix::ffi::OsStringExt;

    use guard_folder_read::{Folder, Reader};

    // Opened again: a duplicate would share its place in the listing.
    let Ok(folder) = at::open_dir(dir.as_fd(), b".") else {
        return Ok(None);
    };
    let folder = Folder::from(std::fs::File::from(folder));
    let mut reader = Reader::default();
    let mut found = Vec::new();
    loop {
        if let Some(deadline) = deadline {
            deadline.check()?;
        }
        let Ok(batch) = reader.next_batch(&folder) else {
            return Ok(None);
        };
        if batch.is_empty() {
            return Ok(Some(found));
        }
        found.extend(batch.into_iter().map(|entry| {
            let seen = entry
                .identity
                .zip(entry.state)
                .map(|(identity, state)| Seen {
                    kind: Kind::File,
                    ino: identity.inode,
                    ctime: state.changed,
                    mode: state.mode,
                    len: state.bytes,
                    shared: identity.links > 1,
                });
            Listed {
                name: entry.name.into_vec(),
                seen,
            }
        }));
    }
}

#[cfg(test)]
#[path = "listing_tests.rs"]
mod tests;
