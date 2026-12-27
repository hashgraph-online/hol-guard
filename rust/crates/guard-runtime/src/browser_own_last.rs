//! The person's own browser comes last.
//!
//! A step in the person's own browser waits for a card. When the agent also has a browser of its
//! own, the reply to that step says so, and the agent can go on there without the person. The card,
//! its choices and the row behind it stay as they are: the person can still choose their own.

use std::path::Path;

use serde_json::{Map, Value};

use crate::browser_driver_connect::DRIVERS;
use crate::browser_own_gate::{gate_open, in_own_browser};
use crate::policy_enforcement::{every_server_entry, starts_own_browser};

/// What the agent is told next to the review link.
pub(crate) const ADVICE: &str = "This step would use the person's own browser. If the agent's own \
     browser can do the job, use that one instead.";

/// `reply` with the advice, when `intent` is a step in the person's own browser that the person has
/// not opened for agents, and `harness` also has a browser that starts for the agent.
pub(crate) fn with_advice(
    reply: String,
    intent: Option<&Value>,
    harness: &str,
    home: &Path,
    cwd: &Path,
) -> String {
    let applies = intent
        .and_then(Value::as_object)
        .is_some_and(|intent| in_own_browser(intent) && !gate_open(intent))
        && agent_browser_connected(harness, home, cwd);
    if applies {
        format!("{reply} {ADVICE}")
    } else {
        reply
    }
}

/// The same for a call on the relay, which knows Guard's folder and not the home it is in. Another
/// place for that folder says nothing about the home, so the reply stays as it is.
pub(crate) fn with_relay_advice(
    reply: String,
    row: &Map<String, Value>,
    harness: &str,
    guard_home: &Path,
    cwd: &Path,
) -> String {
    match guard_home.parent() {
        Some(home) if guard_home.ends_with(".hol-guard") => {
            with_advice(reply, row.get("browser_intent"), harness, home, cwd)
        }
        _ => reply,
    }
}

/// Whether the setup of `harness` names a known driver that starts a browser for the agent.
fn agent_browser_connected(harness: &str, home: &Path, cwd: &Path) -> bool {
    every_server_entry(harness, home, cwd).is_some_and(|entries| {
        entries.iter().any(|entry| {
            DRIVERS.iter().any(|driver| driver.spec_of(entry).is_some())
                && starts_own_browser(entry)
        })
    })
}

#[cfg(test)]
#[path = "browser_own_last_tests.rs"]
mod tests;
