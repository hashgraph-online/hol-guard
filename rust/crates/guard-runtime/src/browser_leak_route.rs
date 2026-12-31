//! Steps that ask today and have a safe other way that does the same job (PRD section 6.1, H2).
//!
//! The list is closed. A step on it is held once with the other way named, and the agent asking
//! again gets the ordinary review. A step that is quiet today is never on it: only private text on
//! its way out holds such a step. The other entry of the plan that Guard can tell today, following
//! a link instead of writing an address, is in `LeakFinding::advice`.

use guard_command::browser_leak_step::LeakStep;
use guard_contracts::PreToolResultV1;

use super::hook::Call;
use super::{Session, BROWSER_REVIEW};

/// A safe other way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SafeRoute {
    /// Read the page instead of running a script on it.
    ReadPage,
}

/// What a held step is told to do instead.
pub(super) const ADVICE: [&str; 1] = ["Read the page with the browser's own reading tool instead."];

impl SafeRoute {
    /// The other way for `call`, whose answer so far is `result`. Only the ordinary review of a
    /// browser call has one. A fresh approval a team or a changed tool needs is a card.
    pub(super) fn of(call: &Call, result: &PreToolResultV1) -> Option<Self> {
        if result.reason_code != BROWSER_REVIEW || result.minimum_action != "review" || call.web {
            return None;
        }
        match call.steps.as_slice() {
            [step] if matches!(step.step, LeakStep::Script(_)) && call.alone && !call.stored => {
                Some(Self::ReadPage)
            }
            _ => None,
        }
    }

    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::ReadPage => "It runs a script on the page.",
        }
    }

    pub(super) fn advice(self) -> &'static str {
        match self {
            Self::ReadPage => ADVICE[0],
        }
    }

    /// What a second try is told by: the step and the site, not the words of the script.
    pub(super) fn binding(self, call: &Call, session: &Session) -> String {
        let page = session.pages.get(&call.tab).unwrap_or_default();
        let site = guard_command::browser_leak_address::site_of(page).unwrap_or_default();
        match self {
            Self::ReadPage => format!("script:{site}"),
        }
    }
}

#[cfg(test)]
#[path = "browser_leak_route_tests.rs"]
mod tests;
