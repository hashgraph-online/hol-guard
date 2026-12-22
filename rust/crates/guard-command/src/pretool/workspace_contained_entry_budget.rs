//! The time one hook call may spend on the contained-entry screens.
//!
//! The screens run after a review is already decided, and only choose between
//! that review and the sandbox. Each keeps its own small limit, but a call
//! runs many of them, and a command read again under another spelling runs
//! them all again. Without a shared limit their sum could outlast the hook,
//! which then blocks a command the user would otherwise have been asked about.
//!
//! A spent budget keeps the review. It never allows a command and never sends
//! one to the sandbox. The launch checks run outside a call and are not
//! limited here.

use crate::pretool::post_merge_hook::memo;
use std::cell::Cell;
use std::time::{Duration, Instant};

/// What every screen of one call may take together. A hook answers within
/// about six seconds, and the ordinary decision needs up to two of them.
const CALL_BUDGET: Duration = Duration::from_millis(if cfg!(test) { 60_000 } else { 2_000 });

thread_local! {
    /// What the open call has left. None outside a call.
    static LEFT: Cell<Option<Duration>> = const { Cell::new(None) };
    /// When the screens running now must stop. None outside the screens.
    static LIMIT: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// One hook call, closed when dropped.
pub(in crate::pretool) struct CallScope {
    outermost: bool,
}

/// Start the budget of a call. Reading the same call again shares it.
#[must_use]
pub(in crate::pretool) fn open_call() -> CallScope {
    let outermost = LEFT.with(Cell::get).is_none();
    if outermost {
        LEFT.with(|left| left.set(Some(CALL_BUDGET)));
    }
    CallScope { outermost }
}

impl Drop for CallScope {
    fn drop(&mut self) {
        if self.outermost {
            LEFT.with(|left| left.set(None));
        }
    }
}

/// One pass over the screens, charged to its call when dropped.
pub(super) struct Screens {
    started: Option<Instant>,
    /// The screens ask the same repository many questions.
    _read: memo::Pass,
}

/// Start a pass. A pass inside another one runs under the outer limit and is
/// charged with it.
#[must_use]
pub(super) fn begin() -> Screens {
    let _read = memo::begin();
    if LIMIT.with(Cell::get).is_some() {
        return Screens {
            started: None,
            _read,
        };
    }
    let now = Instant::now();
    let left = LEFT.with(Cell::get).unwrap_or(CALL_BUDGET);
    LIMIT.with(|limit| limit.set(Some(now + left)));
    Screens {
        started: Some(now),
        _read,
    }
}

impl Drop for Screens {
    fn drop(&mut self) {
        let Some(started) = self.started else {
            crate::pretool::screen_trace::step("wc_entry_budget:81");
            return;
        };
        LIMIT.with(|limit| limit.set(None));
        LEFT.with(|left| {
            left.set(
                left.get()
                    .map(|left| left.saturating_sub(started.elapsed())),
            );
        });
    }
}

/// Whether the screens running now are out of time. Never true outside them.
pub(in crate::pretool) fn spent() -> bool {
    LIMIT
        .with(Cell::get)
        .is_some_and(|limit| Instant::now() >= limit)
}

/// `deadline`, no later than the screens running now must stop.
pub(in crate::pretool) fn within(deadline: Option<Instant>) -> Option<Instant> {
    match (deadline, LIMIT.with(Cell::get)) {
        (Some(deadline), Some(limit)) => Some(deadline.min(limit)),
        (deadline, limit) => deadline.or(limit),
    }
}

/// Run `work` in a call that has only `left` for its screens.
#[cfg(test)]
pub(super) fn with_left<T>(left: Duration, work: impl FnOnce() -> T) -> T {
    let _call = open_call();
    LEFT.with(|stored| stored.set(Some(left)));
    work()
}

#[cfg(test)]
mod tests {
    use super::{begin, open_call, spent, with_left, within, LEFT};
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    #[test]
    fn outside_the_screens_nothing_is_limited() {
        assert!(!spent());
        assert_eq!(within(None), None);
        let deadline = Instant::now();
        assert_eq!(within(Some(deadline)), Some(deadline));
    }

    #[test]
    fn a_call_read_again_gets_only_what_is_left() {
        let _call = open_call();
        let full = LEFT.with(Cell::get);
        {
            let _screens = begin();
            std::thread::sleep(Duration::from_millis(5));
        }
        let left = LEFT.with(Cell::get);
        assert!(left < full);
        // Reading the call again neither refills the budget nor ends it.
        drop(open_call());
        assert_eq!(LEFT.with(Cell::get), left);
    }

    #[test]
    fn a_pass_inside_another_keeps_the_outer_limit() {
        with_left(Duration::ZERO, || {
            let _outer = begin();
            assert!(spent());
            drop(begin());
            assert!(spent());
        });
        assert!(!spent());
    }

    #[test]
    fn a_probe_stops_with_the_screens() {
        with_left(Duration::from_millis(50), || {
            let _screens = begin();
            let late = Instant::now() + Duration::from_secs(5);
            assert!(within(Some(late)).is_some_and(|limit| limit < late));
            assert!(within(None).is_some());
        });
    }
}
