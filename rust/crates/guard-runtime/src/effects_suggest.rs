//! `hol-guard effects suggest`: pins and rules proposed from what the effect
//! log saw (GSB-T163).
//!
//! A suggestion never blocks and never changes anything. Guard writes no
//! policy and pins no host from here: a person reads the suggestion and
//! decides. Each one needs the same thing seen again and again, in more than
//! one session, so a single odd run proposes nothing.
//!
//! - A **rule** is proposed only for a held class the class table marks
//!   relaxable, and only as `notify`, so the crossing still shows. A class
//!   that may not be relaxed is never proposed: such a rule would make the
//!   whole policy file fail to load.
//! - A **pin** is proposed for a host the broker kept refusing because
//!   nobody pinned it. The log names such a host only by a digest, so the
//!   suggestion does too; a person who knows which host the work needs can
//!   check it against the digest before pinning it in the project.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use guard_contracts::EffectRegistry;
use guard_egress_broker::audit_chain;
use guard_egress_broker::audit_log::MAX_AUDIT_BYTES;
use serde_json::{json, Value};

use crate::effects_report::SCHEMA;

/// The fewest sessions a pattern must appear in.
pub(crate) const MIN_SESSIONS: usize = 2;
/// The fewest times a pattern must appear in all.
pub(crate) const MIN_TIMES: u64 = 3;

const HELD: &str = "broker_held_effect";
const UNPINNED: &str = "broker_unknown_host";

#[derive(Default)]
struct Seen {
    times: u64,
    sessions: BTreeSet<String>,
}

impl Seen {
    fn add(&mut self, session: &str) {
        self.times += 1;
        self.sessions.insert(session.to_owned());
    }

    fn repeated(&self) -> bool {
        self.times >= MIN_TIMES && self.sessions.len() >= MIN_SESSIONS
    }
}

/// The suggestions the log supports, as a report.
pub(crate) fn suggest(home: &Path) -> Value {
    let mut held: BTreeMap<String, Seen> = BTreeMap::new();
    let mut unpinned: BTreeMap<String, Seen> = BTreeMap::new();
    for record in audit_chain::records(home, MAX_AUDIT_BYTES) {
        if record.contains_key("phase") {
            continue;
        }
        let text = |name: &str| record.get(name).and_then(Value::as_str);
        let session = text("session").unwrap_or("");
        match text("refusal") {
            Some(HELD) => {
                if let Some(class) = text("effect") {
                    held.entry(class.to_owned()).or_default().add(session);
                }
            }
            Some(UNPINNED) => {
                if let Some(host) = text("host").filter(|host| host.starts_with("unknown:")) {
                    unpinned.entry(host.to_owned()).or_default().add(session);
                }
            }
            _ => {}
        }
    }
    let registry = EffectRegistry::built_in();
    let rules: Vec<Value> = held
        .into_iter()
        .filter(|(class, seen)| {
            seen.repeated() && registry.get(class).is_some_and(|known| known.relaxable)
        })
        .map(|(class, seen)| {
            json!({
                "class": class,
                "held": seen.times,
                "sessions": seen.sessions.len(),
                "rule": {"id": format!("notify-{class}"), "classes": [class], "outcome": "notify"},
            })
        })
        .collect();
    let pins: Vec<Value> = unpinned
        .into_iter()
        .filter(|(_, seen)| seen.repeated())
        .map(|(host, seen)| {
            json!({"host": host, "refused": seen.times, "sessions": seen.sessions.len()})
        })
        .collect();
    json!({"schema": SCHEMA, "status": "ok", "rules": rules, "pins": pins})
}

/// The report as text for a person.
pub(crate) fn render(report: &Value) -> String {
    let list = |name: &str| report.get(name).and_then(Value::as_array).cloned();
    let (rules, pins) = (
        list("rules").unwrap_or_default(),
        list("pins").unwrap_or_default(),
    );
    if rules.is_empty() && pins.is_empty() {
        return "Nothing to suggest: no held change or refused host repeats across sessions.\n"
            .to_owned();
    }
    let number = |item: &Value, name: &str| item.get(name).and_then(Value::as_u64).unwrap_or(0);
    let mut text = String::from("Suggestions only. Guard changes nothing until you do.\n");
    for rule in &rules {
        text.push_str(&format!(
            "\nrule: {} was held {} times in {} sessions. To let it through with a notice, \
add this rule to a policy in effect-policies-v1.json:\n  {}\n",
            rule.get("class").and_then(Value::as_str).unwrap_or(""),
            number(rule, "held"),
            number(rule, "sessions"),
            rule.get("rule").cloned().unwrap_or(Value::Null),
        ));
    }
    for pin in &pins {
        text.push_str(&format!(
            "\npin: a host nobody pinned ({}) was refused {} times in {} sessions. If the work \
needs it, pin it through the project's remotes or registry configuration. The digest is the \
first 12 hex digits of the host name's SHA-256.\n",
            pin.get("host").and_then(Value::as_str).unwrap_or(""),
            number(pin, "refused"),
            number(pin, "sessions"),
        ));
    }
    text
}

#[cfg(test)]
#[path = "effects_suggest_tests.rs"]
mod tests;
