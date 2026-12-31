//! The staged private layer of the Windows workspace-write box (ADR 0031,
//! sections 3 and 4).
//!
//! The box is never granted a live root. It writes a private copy of each
//! root, and Guard copies the difference back after the run:
//!
//! 1. [`Layer::stage`] copies the roots, without the withheld names.
//! 2. [`Layer::copy_back`] reads what the run changed, weighs all of it
//!    against the live roots, keeps the prior state in the undo journal and
//!    only then writes, one checked path at a time.
//! 3. [`restore`] takes a copy-back back, leaving alone every path that has
//!    changed since.
//!
//! A change is refused whole. A link, a name Windows reads as another file, a
//! withheld name, a live file that is no longer the one copied, or a change
//! the journal cannot keep leaves every live root as it was.
//!
//! What the copy does not carry: access lists, attributes and alternate data
//! streams. A live file or folder that holds such a stream, or access rules it
//! does not take from its folder, is never replaced or removed: a change that
//! needs it is refused whole.

mod access;
mod change_set;
mod copy_back;
mod layer;
mod live;
mod restore;
mod stale;
mod streams;

use guard_undo_journal::{JournalError, Limit};
use std::fmt;
use std::io;
use std::path::PathBuf;

pub use copy_back::{CopiedBack, Stopped};
pub use layer::{Folder, Layer};
pub use restore::{restore, Restored};

/// The name of a path Guard never copies in or back, relative to its root.
pub type Withhold<'a> = &'a dyn Fn(&std::path::Path) -> bool;

/// Why a run's layer cannot be made or its changes cannot be copied back.
/// Each one is a hold: the command keeps its review.
#[derive(Debug)]
pub enum Hold {
    /// More entries, bytes or time than one run may use.
    OverBudget(Limit),
    /// The roots cannot be copied: one is a link, or holds a name Windows
    /// spells in a second way or something that is no file or folder.
    NotLayerable,
    /// The layer holds a link, a file with a second name, or a name Windows
    /// reads as another file.
    UnsafeEntry(PathBuf),
    /// The run changed a name Guard withholds.
    WithheldName(PathBuf),
    /// The run changed a name it may only read.
    ProtectedName(PathBuf),
    /// A live path is no longer what the copy began from.
    LiveChanged(PathBuf),
    /// A live path the run replaced or removed holds data beside its content,
    /// or access rules of its own, that the journal does not keep.
    MoreThanContent(PathBuf),
    /// The record names a root that is not one the caller is restoring.
    OtherWorkspace,
    Journal(JournalError),
    Io(io::Error),
}

impl fmt::Display for Hold {
    /// Fixed phrases: no path or name is carried.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OverBudget(limit) => write!(f, "box layer budget exceeded ({})", limit.id()),
            Self::NotLayerable => f.write_str("a root cannot be copied into a box layer"),
            Self::UnsafeEntry(_) => f.write_str("the box left an entry that cannot be copied back"),
            Self::WithheldName(_) => f.write_str("the box changed a withheld name"),
            Self::ProtectedName(_) => f.write_str(crate::PROTECTED_LEFT),
            Self::LiveChanged(_) => f.write_str("a live file changed during the run"),
            Self::MoreThanContent(_) => {
                f.write_str("a live file holds data the undo record cannot keep")
            }
            Self::OtherWorkspace => f.write_str("the record is for another workspace"),
            Self::Journal(error) => error.fmt(f),
            Self::Io(error) => write!(f, "box layer unavailable: {}", error.kind()),
        }
    }
}

impl std::error::Error for Hold {}

impl From<io::Error> for Hold {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<JournalError> for Hold {
    fn from(error: JournalError) -> Self {
        Self::Journal(error)
    }
}

type Result<T> = std::result::Result<T, Hold>;

/// Git's own data, in any spelling of the name: its configuration and hooks
/// name programs the next Git command starts.
fn git_data(path: &std::path::Path) -> bool {
    path.components()
        .any(|part| part.as_os_str().eq_ignore_ascii_case(".git"))
}

#[cfg(test)]
#[path = "box_layer/tests.rs"]
mod tests;
