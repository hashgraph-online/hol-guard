//! Whether a search tool's own scope walk stopped on the clock.
//!
//! A `Glob` or `Grep` is reviewed when its walk finds something, and also when
//! the walk had no time to finish. Only the second is a timeout the hook may
//! retry, and time that ran out somewhere else in the evaluation does not
//! tell the two apart.

use std::cell::Cell;
use std::time::Instant;

thread_local! {
    /// A walk on this thread read the clock and stopped.
    static STOPPED: Cell<bool> = const { Cell::new(false) };
    /// A search tool's proof failed on such a walk during this evaluation.
    static LATE: Cell<bool> = const { Cell::new(false) };
}

/// Whether a walk held to `stop` has none of its time left.
pub(super) fn out_of_time(stop: Option<Instant>) -> bool {
    let spent = stop.is_some_and(|stop| Instant::now() >= stop);
    if spent {
        STOPPED.with(|stopped| stopped.set(true));
    }
    spent
}

/// `proof`'s answer, remembering a refusal that came from a stopped walk. A
/// later reading may be answered from memory, so nothing here forgets one.
pub(super) fn observe(proof: impl FnOnce() -> bool) -> bool {
    STOPPED.with(|stopped| stopped.set(false));
    let proven = proof();
    if !proven && STOPPED.with(Cell::get) {
        LATE.with(|late| late.set(true));
    }
    proven
}

/// Whether a search tool's walk ran out of time in this evaluation.
pub(super) fn search_ran_late() -> bool {
    LATE.with(Cell::get)
}

/// [`search_ran_late`] at the end of the evaluation, which forgets it.
pub(super) fn take_search_ran_late() -> bool {
    LATE.with(|late| late.replace(false))
}

#[cfg(test)]
#[path = "search_scope_late_tests.rs"]
mod tests;
