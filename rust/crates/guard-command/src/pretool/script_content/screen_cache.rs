//! What the source screens of one evaluation have already found.
//!
//! One evaluation reads the same launched program many times over: each
//! rewrite of the command, each projection of it and each question a route
//! asks (`fed::text_needs_withheld`, `inline_uses_network`,
//! `keeps_network_review`, ...) assesses it again, and every assessment
//! screens every local module the program imports. The screens are pure
//! functions of a source's text and of the facts about the program it
//! belongs to, so a module screened once answers the same every later time.
//! Without this, a program importing a large local package screened that
//! package once per question, ran the hook out of time, and the timeout
//! asked the user to review a command the sandbox would have run.
//!
//! The answers live only as long as the evaluation that found them
//! ([`session`]): the next evaluation reads the files again. An answer is
//! keyed by the source's whole text, so a file edited between two readings
//! is screened afresh even within one evaluation.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use super::Language;

/// What the screens found in one source.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) struct Screened {
    pub(super) network: bool,
    pub(super) names_network: bool,
    pub(super) credential_store: bool,
    pub(super) host_reach: bool,
    pub(super) host_reach_beyond_dynamic_code: bool,
    pub(super) host_reach_beyond_library_text: bool,
    pub(super) host_reach_beyond_library_symbols: bool,
}

/// Everything besides the source text a screen's answer depends on: the
/// language, whether the program is Python fed on standard input (only that
/// is screened for host reach) and the facts about the program's other
/// sources (`host_reach::Graph::facts`).
pub(super) type ScreenScope = (Language, bool, (bool, bool, Vec<String>));

thread_local! {
    static DEPTH: Cell<usize> = const { Cell::new(0) };
    static ANSWERS: RefCell<HashMap<ScreenScope, HashMap<String, Screened>>> =
        RefCell::new(HashMap::new());
}

#[cfg(test)]
thread_local! {
    /// Every screen this thread ran, for tests that check how often an
    /// evaluation screens each source.
    static RUNS: RefCell<Vec<(ScreenScope, String)>> = const { RefCell::new(Vec::new()) };
}

fn run(scope: &ScreenScope, source: &str, screen: impl FnOnce() -> Screened) -> Screened {
    #[cfg(test)]
    RUNS.with(|runs| runs.borrow_mut().push((scope.clone(), source.to_owned())));
    #[cfg(not(test))]
    let _ = (scope, source);
    screen()
}

/// Keeps answers until the outermost session on this thread ends.
pub(in crate::pretool) struct Session;

/// Open a session; nested evaluations join the one already open.
pub(in crate::pretool) fn session() -> Session {
    DEPTH.with(|depth| depth.set(depth.get() + 1));
    Session
}

impl Drop for Session {
    fn drop(&mut self) {
        let left = DEPTH.with(|depth| {
            let left = depth.get().saturating_sub(1);
            depth.set(left);
            left
        });
        if left == 0 {
            ANSWERS.with(|answers| answers.borrow_mut().clear());
        }
    }
}

/// The screens' answer for `source` in `scope`, from this session's earlier
/// answer when there is one. Outside a session nothing is kept.
pub(super) fn screened(
    scope: &ScreenScope,
    source: &str,
    screen: impl FnOnce() -> Screened,
) -> Screened {
    if DEPTH.with(Cell::get) == 0 {
        return run(scope, source, screen);
    }
    let known = ANSWERS.with(|answers| {
        answers
            .borrow()
            .get(scope)
            .and_then(|sources| sources.get(source).copied())
    });
    if let Some(known) = known {
        return known;
    }
    let found = run(scope, source, screen);
    ANSWERS.with(|answers| {
        answers
            .borrow_mut()
            .entry(scope.clone())
            .or_default()
            .insert(source.to_owned(), found);
    });
    found
}

#[cfg(test)]
#[path = "screen_cache_tests.rs"]
mod tests;
