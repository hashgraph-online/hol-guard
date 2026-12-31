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

use super::super::removal::inner_checkouts::search;
use super::TIMED_OUT_REVIEW;
use crate::pretool::post_merge_hook::memo;
use crate::pretool::windows_container;
use guard_contracts::PreToolResultV1;
use std::cell::Cell;
use std::time::{Duration, Instant};

/// What every screen of one call may take together. A hook answers within
/// about six seconds, and the ordinary decision needs up to two of them.
const CALL_BUDGET: Duration = Duration::from_millis(if cfg!(test) { 60_000 } else { 2_000 });

/// What a call gets while a test answers for the host. A test asserts the
/// decision, which must not depend on how busy the machine running it is.
const TEST_BUDGET: Duration = Duration::from_secs(60);

fn call_budget() -> Duration {
    if windows_container::answered_for_the_host() {
        TEST_BUDGET
    } else {
        CALL_BUDGET
    }
}

/// How long the entry screens may run once the decision's own budget is spent.
const UNFINISHED_SCREEN_BUDGET: Duration = Duration::from_millis(250);

thread_local! {
    /// What the open call has left. None outside a call.
    static LEFT: Cell<Option<Duration>> = const { Cell::new(None) };
    /// When the screens running now must stop. None outside the screens.
    static LIMIT: Cell<Option<Instant>> = const { Cell::new(None) };
    /// Whether the reading running now can only add a block.
    static BLOCKS_ONLY: Cell<bool> = const { Cell::new(false) };
}

/// A reading asked only whether it is blocked, ended when dropped.
pub(in crate::pretool) struct BlockReading(bool);

/// Read a command again only for a block. The screens choose between a review
/// and the sandbox, which such a reading does not use, so they are left out.
#[must_use]
pub(in crate::pretool) fn read_for_block() -> BlockReading {
    BlockReading(BLOCKS_ONLY.with(|blocks| blocks.replace(true)))
}

/// Whether the screens have an answer to give the reading running now.
pub(in crate::pretool) fn screens_answer() -> bool {
    !BLOCKS_ONLY.with(Cell::get)
}

impl Drop for BlockReading {
    fn drop(&mut self) {
        BLOCKS_ONLY.with(|blocks| blocks.set(self.0));
    }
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
        LEFT.with(|left| left.set(Some(call_budget())));
        search::call_began();
    }
    CallScope { outermost }
}

impl Drop for CallScope {
    fn drop(&mut self) {
        if self.outermost {
            LEFT.with(|left| left.set(None));
            search::call_ended();
        }
    }
}

/// One pass over the screens, charged to its call when dropped.
pub(in crate::pretool) struct Screens {
    started: Option<Instant>,
    /// The screens ask the same repository many questions.
    _read: memo::Pass,
}

/// Start a pass. A pass inside another one runs under the outer limit and is
/// charged with it.
#[must_use]
pub(in crate::pretool) fn begin() -> Screens {
    let _read = memo::begin();
    if LIMIT.with(Cell::get).is_some() {
        return Screens {
            started: None,
            _read,
        };
    }
    let now = Instant::now();
    let left = LEFT.with(Cell::get).unwrap_or_else(call_budget);
    LIMIT.with(|limit| limit.set(Some(now + left)));
    Screens {
        started: Some(now),
        _read,
    }
}

impl Drop for Screens {
    fn drop(&mut self) {
        let Some(started) = self.started else {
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

/// The deadline the entry screens run under. A review that stands because
/// its check ran out of time arrives with the budget spent, and a screen
/// with no time left keeps the review, so the screens get a short budget of
/// their own.
pub(in crate::pretool) fn screen_deadline(
    result: &PreToolResultV1,
    deadline: Option<Instant>,
) -> Option<Instant> {
    let now = Instant::now();
    if result.reason_code == TIMED_OUT_REVIEW && deadline.is_some_and(|limit| limit <= now) {
        Some(now + UNFINISHED_SCREEN_BUDGET)
    } else {
        deadline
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
    use super::{begin, open_call, read_for_block, screens_answer, spent, with_left, within, LEFT};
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
    fn a_reading_for_a_block_leaves_the_screens_out() {
        assert!(screens_answer());
        {
            let _outer = read_for_block();
            drop(read_for_block());
            assert!(!screens_answer());
        }
        assert!(screens_answer());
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
