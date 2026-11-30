//! The resident's direct answer may defer a hook to the daemon after the edge
//! already counted the call, for instance when a read probe runs out of its
//! budget. The daemon then evaluates the same call again and counts it a
//! second time. A [`DirectAttempt`] remembers each session's counts as they
//! stood before the direct evaluation and puts them back when it defers, so a
//! call is counted once whichever lane answers it.

use std::cell::RefCell;
use std::time::Instant;

use super::store::Store;
use super::{tracker, Session, Tracker};

/// One session's counts before the direct evaluation touched them.
struct Prior {
    session: String,
    guard_home: String,
    before: Option<Session>,
}

thread_local! {
    static ATTEMPT: RefCell<Option<Vec<Prior>>> = const { RefCell::new(None) };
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
        let priors = ATTEMPT
            .with(|attempt| attempt.borrow_mut().take())
            .unwrap_or_default();
        if priors.is_empty() {
            return;
        }
        let Ok(mut tracker) = tracker().lock() else {
            return;
        };
        restore(&mut tracker, priors, Instant::now());
    }
}

impl Drop for DirectAttempt {
    fn drop(&mut self) {
        ATTEMPT.with(|attempt| *attempt.borrow_mut() = None);
    }
}

/// Records `session`'s counts before this call changes them, once per direct
/// attempt. Outside a direct attempt it does nothing.
pub(super) fn note(
    tracker: &Tracker,
    store: Option<&Store>,
    session: &str,
    guard_home: &str,
    now: Instant,
) {
    ATTEMPT.with(|attempt| {
        let mut attempt = attempt.borrow_mut();
        let Some(priors) = attempt.as_mut() else {
            return;
        };
        if priors
            .iter()
            .any(|prior| prior.session == session && prior.guard_home == guard_home)
        {
            return;
        }
        let remembered = || tracker.sessions.get(session).cloned();
        let before = match store.map(|store| store.load(session, now)) {
            Some(Ok(saved)) => saved,
            Some(Err(())) | None => remembered(),
        };
        priors.push(Prior {
            session: session.to_owned(),
            guard_home: guard_home.to_owned(),
            before,
        });
    });
}

/// Puts each session back the way it was, newest change first.
fn restore(tracker: &mut Tracker, priors: Vec<Prior>, now: Instant) {
    for prior in priors.into_iter().rev() {
        let store = Store::open(&prior.guard_home);
        match prior.before {
            Some(session) => {
                if let Some(store) = &store {
                    store.save(&prior.session, &session, now);
                }
                tracker.sessions.insert(prior.session, session);
            }
            None => {
                if let Some(store) = &store {
                    store.remove(&prior.session);
                }
                tracker.sessions.remove(&prior.session);
            }
        }
    }
}

#[cfg(all(test, unix))]
#[path = "edge_session_cascade_direct_tests.rs"]
mod tests;
