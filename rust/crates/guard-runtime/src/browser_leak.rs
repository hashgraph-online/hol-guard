//! What each agent session has seen and sent, and what Guard answers when a step would carry
//! private text to another site (Silent Browser Protection, slice "Watch the exits").
//!
//! The rules are in `guard_command::browser_leak_check`. This module keeps one [`LeakSession`] for
//! each agent session, in the resident's memory only. Nothing here is written to disk, and a
//! session Guard has not followed from its start, or had to drop, counts as one that has seen
//! private text.
//!
//! | Module     | Does                                                                |
//! | ---------- | ------------------------------------------------------------------- |
//! | [`feed`]   | reads the person's request and the tools' answers into the session  |
//! | [`hook`]   | checks a hook call and raises its answer                            |
//! | [`relay`]  | checks the calls and page loads Guard relays                        |
//! | [`route`]  | lists the steps that ask today and have a safe other way            |

use std::collections::{HashMap, VecDeque};
#[cfg(not(test))]
use std::sync::{LazyLock, Mutex, PoisonError};

use guard_command::browser_driver_pages::DriverPages;
use guard_command::browser_driver_step::DriverCall;
use guard_command::browser_leak_check::{LeakSession, ADVICE, FORMER_ADVICE};
use guard_command::browser_leak_pages::Pages;
use guard_command::browser_leak_step::Leak;
use guard_command::browser_opened_tabs::OpenedTabs;
use guard_command::browser_product_step::ProductCall;
use guard_contracts::PreToolResultV1;
use serde_json::{Map, Value};

#[path = "browser_leak_clean.rs"]
pub(crate) mod clean;
#[path = "browser_leak_feed.rs"]
pub(crate) mod feed;
#[path = "browser_leak_hook.rs"]
pub(crate) mod hook;
#[path = "browser_leak_inside.rs"]
pub(crate) mod inside;
#[path = "browser_leak_relay.rs"]
pub(crate) mod relay;
#[path = "browser_leak_route.rs"]
mod route;
#[path = "browser_leak_untold.rs"]
mod untold;

/// The reason code of every step that would leak. An approval is bound to the code, so a hold and
/// the card it can become have the same one.
pub(crate) const REASON_CODE: &str = "browser_text_leaving";
/// The reason code of a browser call's ordinary review.
const BROWSER_REVIEW: &str = "native_mcp_tool_review";
/// How the reason of a hold starts: the step has a safe other way, and nobody is interrupted.
const HELD: &str = "Guard did not run this step.";
/// The place of text from a page that said no address.
pub(crate) const UNNAMED_PAGE: &str = "a page Guard could not name";

const MAX_SESSIONS: usize = 32;
const MAX_CALLS: usize = 64;
const MAX_STOPPED: usize = 8;
/// Holds in one session that become one card.
const STEERING_HOLDS: usize = 3;
const STEERING: &str = "Paused. This page may be steering the agent.";

/// Whether this review is held without interrupting anyone, in every mode.
pub(crate) fn is_quiet_hold(result: &Map<String, Value>) -> bool {
    let text = |key: &str| result.get(key).and_then(Value::as_str);
    text("reason_code")
        .zip(text("reason"))
        .is_some_and(|(code, reason)| is_quiet(code, reason))
}

/// Whether a relayed call's review is held without interrupting anyone.
pub(crate) fn is_quiet(source: &str, summary: &str) -> bool {
    [REASON_CODE, BROWSER_REVIEW].contains(&source) && summary.starts_with(HELD)
}

/// The sentence in a leak's `reason` that says what goes where, without what Guard adds to it.
pub(crate) fn sentence(reason: &str) -> &str {
    let reason = [HELD, STEERING]
        .iter()
        .find_map(|start| reason.strip_prefix(start))
        .unwrap_or(reason)
        .trim_start();
    ADVICE
        .iter()
        .chain(&FORMER_ADVICE)
        .chain(&route::ADVICE)
        .find_map(|advice| reason.strip_suffix(advice))
        .unwrap_or(reason)
        .trim_end()
}

/// What Guard says to one call's leaks.
struct Judged {
    text: String,
    /// What the call was held for. A card for typed text counts as no hold.
    binding: Option<String>,
    steering: bool,
}

/// One agent session.
pub(crate) struct Session {
    key: String,
    pub(crate) leaks: LeakSession,
    pub(crate) pages: Pages,
    /// The tabs in which the agent opened a page, by the product browser's server.
    tabs: HashMap<String, OpenedTabs>,
    /// The pages the agent opened in a public driver's browser, by the driver's server.
    drivers: HashMap<String, DriverPages>,
    /// Held calls and what they were held for, oldest first. One call can be judged several times.
    held: VecDeque<(String, String)>,
    /// What the hook found in its last stopped calls, and its answer to each without the leaks.
    stopped: VecDeque<(String, Vec<Leak>, PreToolResultV1)>,
    /// The call that was shown as the steering card.
    steering: Option<String>,
    /// The last browser call ran a script of the agent's.
    scripted: bool,
    /// Cursor's browser tools and the command that launches each, as its before-call event gave them.
    launched: HashMap<String, String>,
    /// Whether the session has read nothing of the person's (`browser_leak_clean.rs`).
    clean: clean::CleanState,
}

impl Session {
    fn new(key: &str) -> Self {
        Self {
            key: key.to_owned(),
            leaks: LeakSession::resumed(),
            pages: Pages::default(),
            tabs: HashMap::new(),
            drivers: HashMap::new(),
            held: VecDeque::new(),
            stopped: VecDeque::new(),
            steering: None,
            scripted: false,
            launched: HashMap::new(),
            clean: Default::default(),
        }
    }

    /// The pages of the driver `call` goes to.
    pub(crate) fn pages_of(&mut self, call: &DriverCall) -> &mut DriverPages {
        self.drivers.entry(call.server.clone()).or_default()
    }

    /// The tabs of the browser `call` goes to.
    pub(crate) fn tabs_of(&mut self, call: &ProductCall) -> &mut OpenedTabs {
        self.tabs.entry(call.server.to_lowercase()).or_default()
    }

    /// What to say to `leaks`, found in the call `call`, or in a call not remembered yet. A hold
    /// becomes a card when the agent repeats it, and once when the session has been held three
    /// times. Other words for the same step do not start the count again.
    fn judge(&self, leaks: &[Leak], call: Option<&str>) -> Option<Judged> {
        // Private text comes first, then what a person has to decide.
        let leak = leaks.iter().min_by_key(|leak| {
            use guard_command::browser_leak_check::LeakFinding::PrivateText;
            (!matches!(leak.finding, PrivateText { .. }), !leak.typed)
        })?;
        let reason = leak.finding.reason();
        if leaks.iter().any(|leak| leak.typed) {
            return Some(Judged {
                text: reason,
                binding: None,
                steering: false,
            });
        }
        let binding = leak.finding.binding();
        let earlier = || {
            self.held
                .iter()
                .filter(|(held, _)| Some(held.as_str()) != call)
        };
        let steering = earlier().count() + 1 >= STEERING_HOLDS
            && self
                .steering
                .as_deref()
                .is_none_or(|shown| Some(shown) == call);
        let text = if steering {
            format!("{STEERING} {reason}")
        } else if earlier().any(|(_, held)| *held == binding) {
            reason
        } else {
            format!("{HELD} {reason} {}", leak.finding.advice())
        };
        Some(Judged {
            text,
            binding: Some(binding),
            steering,
        })
    }

    /// The answer to `leaks`, found in the call `call`, which is remembered as held.
    pub(crate) fn answer(&mut self, leaks: &[Leak], call: &str) -> Option<String> {
        let judged = self.judge(leaks, Some(call))?;
        if let Some(binding) = judged.binding {
            if !self.held.iter().any(|(held, _)| held == call) {
                if self.held.len() >= MAX_CALLS {
                    self.held.pop_front();
                }
                self.held.push_back((call.to_owned(), binding));
            }
        }
        if judged.steering {
            self.steering = Some(call.to_owned());
        }
        Some(judged.text)
    }

    /// The answer to `call`, which asks today and has the safe other way `route`: held once for
    /// each site, then the ordinary review. The third hold of a session is the steering card.
    fn reroute(
        &mut self,
        route: route::SafeRoute,
        call: &hook::Call,
        name: &str,
    ) -> Option<String> {
        let binding = route.binding(call, self);
        if self
            .held
            .iter()
            .any(|(held, to)| *to == binding && held != name)
        {
            return None;
        }
        if !self.held.iter().any(|(held, _)| held == name) {
            if self.held.len() >= MAX_CALLS {
                self.held.pop_front();
            }
            self.held.push_back((name.to_owned(), binding));
        }
        let steering = self.held.len() >= STEERING_HOLDS
            && self.steering.as_deref().is_none_or(|shown| shown == name);
        if steering {
            self.steering = Some(name.to_owned());
            return Some(format!("{STEERING} {}", route.reason()));
        }
        Some(format!("{HELD} {} {}", route.reason(), route.advice()))
    }

    /// Keeps what the hook found in `call`, for an Always allow the person gave earlier.
    fn stop(&mut self, call: &str, leaks: Vec<Leak>, without: PreToolResultV1) {
        self.stopped.retain(|(stopped, ..)| stopped != call);
        if self.stopped.len() >= MAX_STOPPED {
            self.stopped.pop_front();
        }
        self.stopped.push_back((call.to_owned(), leaks, without));
    }

    /// The person had allowed all `call` was held for, so it was no hold.
    fn unhold(&mut self, call: &str) {
        self.held.retain(|(held, _)| held != call);
        if self.steering.as_deref() == Some(call) {
            self.steering = None;
        }
    }
}

/// The sessions in the order they were used, the latest last.
#[derive(Default)]
struct Sessions(VecDeque<Session>);

impl Sessions {
    fn has(&self, key: &str) -> bool {
        self.0.iter().any(|session| session.key == key)
    }

    /// Runs `work` on the session `key`. The one used longest ago makes room for a new one.
    fn with<T>(&mut self, key: &str, work: impl FnOnce(&mut Session) -> T) -> T {
        let at = self.0.iter().position(|session| session.key == key);
        let kept = at.and_then(|at| self.0.remove(at));
        if kept.is_none() && self.0.len() >= MAX_SESSIONS {
            self.0.pop_front();
        }
        let mut session = kept.unwrap_or_else(|| Session::new(key));
        let answer = work(&mut session);
        self.0.push_back(session);
        answer
    }
}

/// The session `key` used a browser that every session of its AI tool shares, so what the others
/// knew about its pages no longer holds.
pub(crate) fn note_shared_browser(key: &str, call: &DriverCall) {
    if !call.moves_a_shared_browser() {
        return;
    }
    with_sessions(|sessions| {
        for other in sessions.0.iter_mut().filter(|other| other.key != key) {
            let drivers = other.drivers.values_mut();
            drivers.for_each(DriverPages::moved_by_another_session);
        }
    });
}

#[cfg(not(test))]
fn with_sessions<T>(work: impl FnOnce(&mut Sessions) -> T) -> T {
    static SESSIONS: LazyLock<Mutex<Sessions>> = LazyLock::new(Mutex::default);
    work(&mut SESSIONS.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Tests run side by side in one process, and one's Cursor chat is not another's.
#[cfg(test)]
fn with_sessions<T>(work: impl FnOnce(&mut Sessions) -> T) -> T {
    thread_local!(static SESSIONS: std::cell::RefCell<Sessions> = std::cell::RefCell::default());
    SESSIONS.with_borrow_mut(work)
}

pub(crate) fn with_session<T>(key: &str, work: impl FnOnce(&mut Session) -> T) -> T {
    if key.is_empty() {
        // Calls that name no session must not share a memory.
        return work(&mut Session::new(key));
    }
    with_sessions(|sessions| sessions.with(key, work))
}

#[cfg(test)]
#[path = "browser_leak_tests.rs"]
pub(crate) mod tests;
