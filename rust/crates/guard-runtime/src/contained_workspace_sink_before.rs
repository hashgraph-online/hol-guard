//! What is done before a macOS box starts, side by side.
//!
//! Compiling the profile searches every name in the workspace, the note of
//! Git's links reads Git's data, and the undo copies read both. None uses a
//! result of another, so each run waits for the longest and not for the sum.

use super::{Failure, Outcome, SANDBOX_UNAVAILABLE};

/// Run `prepare` on this thread with `note` and `keep` on threads of their
/// own. Every one has ended when this returns, and when one fails what the
/// others made is undone by `forget` and `discard`. The failure reported is
/// the first in that order, whichever ended first.
pub(super) fn side_by_side<P, N: Send, K: Send>(
    prepare: impl FnOnce() -> Outcome<P>,
    note: impl Fn() -> Outcome<N> + Sync,
    keep: impl Fn() -> Outcome<K> + Sync,
    forget: impl FnOnce(N),
    discard: impl FnOnce(K),
) -> Outcome<(P, N, K)> {
    let (prepared, noted, kept) = std::thread::scope(|scope| {
        let named = |name: &str| std::thread::Builder::new().name(name.to_owned());
        let noting = named("sink-git-note").spawn_scoped(scope, &note);
        let keeping = named("sink-undo-copy").spawn_scoped(scope, &keep);
        let prepared = prepare();
        // A thread that could not be started is done here instead.
        let noted = noting.map_or_else(|_| note(), |thread| ended(thread.join()));
        let kept = keeping.map_or_else(|_| keep(), |thread| ended(thread.join()));
        (prepared, noted, kept)
    });
    match (prepared, noted, kept) {
        (Ok(prepared), Ok(noted), Ok(kept)) => Ok((prepared, noted, kept)),
        (prepared, noted, kept) => {
            let failures = [
                prepared.err(),
                noted.map(forget).err(),
                kept.map(discard).err(),
            ];
            Err(failures
                .into_iter()
                .flatten()
                .next()
                .unwrap_or_else(stopped))
        }
    }
}

fn ended<T>(joined: std::thread::Result<Outcome<T>>) -> Outcome<T> {
    joined.unwrap_or_else(|_| Err(stopped()))
}

fn stopped() -> Failure {
    Failure::new(
        SANDBOX_UNAVAILABLE,
        "HOL Guard did not run this command: a check before it did not finish.",
    )
}

#[cfg(test)]
#[path = "contained_workspace_sink_before_tests.rs"]
mod tests;
