//! The undo journal (ADR 0027).
//!
//! A contained run writes the workspace without asking only because every
//! local change it makes can be taken back. This crate keeps the prior state
//! of each path a run changed, inside the run's writable roots, and restores
//! it on request.
//!
//! Two ways in share one record format:
//!
//! - [`capture::keep_named`] keeps the current state of named paths. The Linux
//!   box calls it with the paths its overlay upper layer names, before the
//!   overlay is copied back. Restore calls it before it writes.
//! - [`snapshot::Snapshot`] clones a writable root before a run and keeps,
//!   after the run, only the entries the run changed. The macOS box uses it,
//!   because its runs write the workspace in place.
//!
//! [`write_ahead`] is the third, for a box that copies its layer back one path
//! at a time. It records every path as pending before the first is written and
//! marks each one as it lands, so a crash in between can still be told apart.
//!
//! A change the journal cannot keep within [`Budget`] is an error the caller
//! turns into a hold. So is a journal that cannot be opened or written: the
//! journal never fails open into an unkept change.

use std::fmt;
use std::time::Duration;

pub mod catalog;
pub mod record;
pub mod write_ahead;

#[cfg(unix)]
mod at;
#[cfg(unix)]
pub mod capture;
#[cfg(unix)]
pub mod dropped;
#[cfg(unix)]
mod expiring;

#[cfg(unix)]
mod git_seal;
#[cfg(unix)]
mod listing;
#[cfg(unix)]
pub mod locate;
#[cfg(unix)]
mod locks;
#[cfg(unix)]
pub mod restore;
#[cfg(unix)]
pub mod retention;
#[cfg(unix)]
mod settle_trees;
#[cfg(unix)]
mod sharing;
#[cfg(unix)]
pub mod snapshot;
#[cfg(unix)]
pub mod store;
#[cfg(unix)]
mod tree_plan;
#[cfg(unix)]
mod trees;

/// What one contained run may ask the journal to keep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Paths examined, kept or not.
    pub entries: usize,
    /// Bytes copied. A clone that shares storage counts as zero.
    pub bytes: u64,
    /// Wall time spent capturing. The default leaves room for a busy machine:
    /// running out of it refuses a command that did nothing wrong.
    pub time: Duration,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            entries: 100_000,
            bytes: 1 << 30,
            time: Duration::from_secs(10),
        }
    }
}

/// The limit a capture ran into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    Entries,
    Bytes,
    Time,
    /// The journal's volume is short of free space even after expiry.
    DiskPressure,
}

impl Limit {
    pub fn id(self) -> &'static str {
        match self {
            Self::Entries => "entries",
            Self::Bytes => "bytes",
            Self::Time => "time",
            Self::DiskPressure => "disk_pressure",
        }
    }
}

/// Why the journal could not keep a change. Every variant means the change
/// is held: the caller must not let it reach the workspace unkept.
#[derive(Debug)]
pub enum JournalError {
    /// Keeping the change would exceed the budget.
    OverBudget(Limit),
    /// The journal could not be opened, read or written. The detail is a
    /// fixed phrase; no path or name is carried.
    Unavailable(&'static str),
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OverBudget(limit) => write!(f, "undo journal budget exceeded ({})", limit.id()),
            Self::Unavailable(what) => write!(f, "undo journal unavailable: {what}"),
        }
    }
}

impl std::error::Error for JournalError {}

pub type Result<T> = std::result::Result<T, JournalError>;

/// Maps an I/O failure to a fixed phrase, so no path reaches an error.
pub(crate) fn unavailable<E>(what: &'static str) -> impl FnOnce(E) -> JournalError {
    move |_| JournalError::Unavailable(what)
}
