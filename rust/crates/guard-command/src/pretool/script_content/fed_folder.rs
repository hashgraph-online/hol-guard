//! The folder a fed Python program runs in when the list entered it with a
//! `cd` that a step reader has followed.
//!
//! The screens read a program from the text of the whole command, where an
//! earlier `cd` leaves the folder open, so they count what it imports as
//! unread. A reader that planned the run knows the folder. While its answer is
//! held here, the imports are looked for there and read like any others.

use std::cell::RefCell;
use std::path::PathBuf;

thread_local! {
    static FOLDER: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// Holds the folder until it is dropped, then puts back what was there.
#[must_use]
pub(in crate::pretool) struct Held(Option<PathBuf>);

/// Read the one fed Python program of the call from `folder`. `None` leaves
/// the folder open.
pub(in crate::pretool) fn hold(folder: Option<PathBuf>) -> Held {
    Held(FOLDER.with(|held| held.replace(folder)))
}

impl Drop for Held {
    fn drop(&mut self) {
        FOLDER.with(|held| held.replace(self.0.take()));
    }
}

pub(in crate::pretool) fn held() -> Option<PathBuf> {
    FOLDER.with(|held| held.borrow().clone())
}
