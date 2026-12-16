//! What sandboxed commands changed on disk, from the undo journal, for the
//! session effect summary (GSB-T144, GSB-T151).
//!
//! Every change a box makes inside the workspace is journaled before it
//! lands. The summary counts each call's journaled paths by class: harness
//! configuration and agent instruction files, Git metadata, and the rest of
//! the workspace. It never prints a path. A person who wants the paths reads
//! them with `hol-guard undo`, which can also restore them.

use std::collections::BTreeMap;
use std::path::Path;

use guard_command::steers_harness;
use guard_undo_journal::record::{components, decode, CallRecord, Origin, Prior};
use guard_undo_journal::store::{Journal, Session};
use serde_json::{json, Value};

/// The most calls one session lists. The session totals still count every
/// call.
pub(crate) const MAX_LISTED_CALLS: usize = 200;

/// A path's class in the summary.
fn class(record: &CallRecord, path: &str) -> &'static str {
    if record.metadata {
        return "repository_metadata";
    }
    let bytes = decode(path).unwrap_or_default();
    let Some(parts) = components(&bytes) else {
        return "workspace";
    };
    let parts: Vec<String> = parts
        .iter()
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    if steers_harness(parts.iter().map(String::as_str)) {
        "harness_configuration"
    } else {
        "workspace"
    }
}

/// One call's journaled paths, counted by class and by what the call did to
/// each: created it, or replaced or removed what was there.
fn call_counts(record: &CallRecord) -> (BTreeMap<&'static str, u64>, u64, u64) {
    let mut classes = BTreeMap::new();
    let (mut created, mut replaced) = (0, 0);
    for kept in &record.entries {
        *classes.entry(class(record, &kept.path)).or_default() += 1;
        match kept.prior {
            Prior::Absent => created += 1,
            _ => replaced += 1,
        }
    }
    (classes, created, replaced)
}

fn session_changes(session: &Session) -> Value {
    let mut totals: BTreeMap<&'static str, u64> = BTreeMap::new();
    let (mut created, mut replaced, mut calls) = (0u64, 0u64, 0u64);
    let mut listed = Vec::new();
    for record in session.calls.iter().filter(|r| r.origin == Origin::Run) {
        let (classes, made, swapped) = call_counts(record);
        for (name, count) in &classes {
            *totals.entry(name).or_default() += count;
        }
        created += made;
        replaced += swapped;
        calls += 1;
        if listed.len() < MAX_LISTED_CALLS {
            listed.push(json!({
                "call": record.call,
                "at": record.created_at,
                "paths": classes,
                "created": made,
                "replaced": swapped,
            }));
        }
    }
    json!({
        "calls": calls,
        "paths": totals,
        "created": created,
        "replaced": replaced,
        "listed": listed,
    })
}

/// Each journal session's changes, keyed by the journal's session digest.
/// No journal, or one that cannot be read, gives none: the summary reports
/// what it could read and never creates a journal to read it.
pub(crate) fn by_session(home: &Path) -> BTreeMap<String, Value> {
    if !home.join("journal").join("v1").join("sessions").is_dir() {
        return BTreeMap::new();
    }
    let Ok(sessions) = Journal::open(home).and_then(|journal| journal.sessions()) else {
        return BTreeMap::new();
    };
    sessions
        .iter()
        .map(|session| (session.digest.clone(), session_changes(session)))
        .filter(|(_, changes)| changes["calls"].as_u64().unwrap_or(0) > 0)
        .collect()
}

/// The journal digest a session id maps to.
pub(crate) fn digest(session: &str) -> String {
    Journal::session_digest(session)
}

#[cfg(test)]
#[path = "effects_changes_tests.rs"]
mod tests;
