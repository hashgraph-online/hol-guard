//! The resident's direct answer may defer a hook to the daemon after the edge
//! already counted the call, for instance when a read probe runs out of its
//! budget. The daemon then evaluates the same call again and counts it a
//! second time. A [`DirectAttempt`] remembers each entry its call added to a
//! session and takes just those entries back out when it defers, so a call is
//! counted once whichever lane answers it. Calls other hooks counted in the
//! meantime, on another worker or in another runtime process, stay counted.

use std::cell::RefCell;
use std::time::{Duration, Instant};

use super::store::Store;
use super::{tracker, Tracker};

/// How far a time read back from the store may sit from the instant it was
/// saved from: the store keeps whole milliseconds.
const SAVED_SLACK: Duration = Duration::from_millis(5);

/// What one counted call added to its session.
struct Added {
    session: String,
    guard_home: String,
    digest: [u8; 32],
    at: Instant,
    spawned: usize,
    request: Option<String>,
}

thread_local! {
    static ATTEMPT: RefCell<Option<Vec<Added>>> = const { RefCell::new(None) };
}

/// A direct evaluation in progress on this thread.
pub(crate) struct DirectAttempt {
    _not_send: std::marker::PhantomData<*const ()>,
}

impl DirectAttempt {
    pub(crate) fn begin() -> Self {
        ATTEMPT.with(|attempt| *attempt.borrow_mut() = Some(Vec::new()));
        Self {
            _not_send: std::marker::PhantomData,
        }
    }

    /// The resident answered the hook itself, so its counts stand.
    pub(crate) fn answered(self) {}

    /// The hook went on to the daemon, which counts the call itself.
    pub(crate) fn deferred(self) {
        let added = ATTEMPT
            .with(|attempt| attempt.borrow_mut().take())
            .unwrap_or_default();
        if added.is_empty() {
            return;
        }
        let Ok(mut tracker) = tracker().lock() else {
            return;
        };
        for entry in added.iter().rev() {
            undo(&mut tracker, entry, Instant::now());
        }
    }
}

impl Drop for DirectAttempt {
    fn drop(&mut self) {
        ATTEMPT.with(|attempt| *attempt.borrow_mut() = None);
    }
}

/// Records the call this hook just counted in `session` at `at`, with the
/// `spawned` subagents it started. Outside a direct attempt it does nothing.
pub(super) fn counted(
    (session, guard_home): (&str, &str),
    digest: [u8; 32],
    at: Instant,
    spawned: usize,
    request: Option<&str>,
) {
    ATTEMPT.with(|attempt| {
        if let Some(added) = attempt.borrow_mut().as_mut() {
            added.push(Added {
                session: session.to_owned(),
                guard_home: guard_home.to_owned(),
                digest,
                at,
                spawned,
                request: request
                    .filter(|request| !request.is_empty())
                    .map(str::to_owned),
            });
        }
    });
}

/// Takes `added` back out of the session as it stands now. The saved counts
/// win over this process's memory, as when a call is counted, since another
/// runtime process may have seen later calls.
fn undo(tracker: &mut Tracker, added: &Added, now: Instant) {
    let store = Store::open(&added.guard_home);
    match store.as_ref().map(|store| store.load(&added.session, now)) {
        Some(Ok(Some(saved))) => {
            tracker.sessions.insert(added.session.clone(), saved);
        }
        Some(Ok(None)) => {
            tracker.sessions.remove(&added.session);
        }
        Some(Err(())) | None => {}
    }
    let Some(session) = tracker.sessions.get_mut(&added.session) else {
        return;
    };
    let near = |at: &Instant| {
        (*at)
            .max(added.at)
            .saturating_duration_since((*at).min(added.at))
            <= SAVED_SLACK
    };
    // Calls of the same command within those few milliseconds count the same,
    // so taking back the newest one leaves every streak as it would be.
    if let Some(index) = session
        .calls
        .iter()
        .rposition(|call| call.digest == added.digest && near(&call.at))
    {
        session.calls.remove(index);
    }
    for _ in 0..added.spawned {
        let Some(index) = session.spawns.iter().rposition(near) else {
            break;
        };
        session.spawns.remove(index);
    }
    if let Some(request) = &added.request {
        session.requests.retain(|(seen, _)| seen != request);
    }
    let empty =
        session.calls.is_empty() && session.spawns.is_empty() && session.requests.is_empty();
    if let Some(store) = &store {
        if empty {
            store.remove(&added.session);
        } else {
            store.save(&added.session, session, now);
        }
    }
    if empty {
        tracker.sessions.remove(&added.session);
    }
}

#[cfg(all(test, unix))]
#[path = "edge_session_cascade_direct_tests.rs"]
mod tests;
