//! What is checked before a macOS box starts, side by side.
//!
//! Compiling the profile searches every name in the workspace, and the note
//! of Git's links reads Git's data. Neither uses a result of the other, so a
//! run waits for the longer and not for the sum. The undo copy is not taken
//! here: it has to show the workspace as it is when the box starts, and once
//! it is taken it can be restored.

use std::panic::{catch_unwind, AssertUnwindSafe};

use super::{Failure, Outcome, SANDBOX_UNAVAILABLE};

/// Run `prepare` on this thread with `note` on a thread of its own. Both have
/// ended when this returns, and a note made for a run that cannot be prepared
/// is removed by `forget`. When both fail, the failure of `prepare` is the one
/// reported.
pub(super) fn side_by_side<P, N: Send>(
    prepare: impl FnOnce() -> Outcome<P>,
    note: impl Fn() -> Outcome<N> + Sync,
    forget: impl FnOnce(N),
) -> Outcome<(P, N)> {
    let (prepared, noted) = std::thread::scope(|scope| {
        let named = std::thread::Builder::new().name("sink-git-note".to_owned());
        let noting = named.spawn_scoped(scope, &note);
        let prepared = ended(catch_unwind(AssertUnwindSafe(prepare)));
        // A thread that could not be started is done here instead.
        let noted = noting.map_or_else(
            |_| ended(catch_unwind(AssertUnwindSafe(&note))),
            |thread| ended(thread.join()),
        );
        (prepared, noted)
    });
    match (prepared, noted) {
        (Ok(prepared), Ok(noted)) => Ok((prepared, noted)),
        (Err(failure), Ok(noted)) => {
            forget(noted);
            Err(failure)
        }
        (Err(failure), Err(_)) | (Ok(_), Err(failure)) => Err(failure),
    }
}

/// What a step returned, or a failure when it panicked.
fn ended<T>(joined: std::thread::Result<Outcome<T>>) -> Outcome<T> {
    joined.unwrap_or_else(|_| {
        Err(Failure::new(
            SANDBOX_UNAVAILABLE,
            "HOL Guard did not run this command: a check before it did not finish.",
        ))
    })
}

#[cfg(test)]
#[path = "contained_workspace_sink_before_tests.rs"]
mod tests;
