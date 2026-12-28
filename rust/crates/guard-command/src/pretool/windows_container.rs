//! Whether this Windows host can start Guard's container at all.
//!
//! A contained launch needs a private desktop, which some accounts may not
//! make. Such a launch is refused before the command starts, so nothing runs
//! unprotected, but the refusal reaches the user as an error with nothing to
//! approve. Routing asks first: where the answer is no, a command keeps the
//! decision Guard makes on a machine with no sandbox.

use std::cell::Cell;

thread_local! {
    static ANSWER: Cell<Option<bool>> = const { Cell::new(None) };
}

/// Whether a command may be routed into the Windows container.
pub(in crate::pretool) fn available() -> bool {
    cfg!(windows)
        && ANSWER
            .get()
            .unwrap_or_else(guard_runtime_windows_process::private_desktop_available)
}

/// Whether a test answers for the host on this thread.
pub(in crate::pretool) fn answered_for_the_host() -> bool {
    ANSWER.get().is_some()
}

/// Judges on this thread as if the host had given `answer`, until the guard
/// drops. For tests: a wrong yes still meets the launch's own refusal, and a
/// no only leaves the review in place. The contained-entry screens also get
/// more time, so a slow machine does not change what a test sees.
#[doc(hidden)]
pub fn answering(answer: bool) -> Answering {
    Answering(ANSWER.replace(Some(answer)))
}

#[doc(hidden)]
#[must_use]
pub struct Answering(Option<bool>);

impl Drop for Answering {
    fn drop(&mut self) {
        let outer = self.0;
        let _ = ANSWER.try_with(|answer| answer.set(outer));
    }
}
