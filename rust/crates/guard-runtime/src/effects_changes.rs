//! What sandboxed commands changed on disk, from the undo journal, for the
//! session effect summary (GSB-T144, GSB-T151).
//!
//! Every change a box makes inside the workspace is journaled before it
//! lands. The summary counts each call's journaled paths by class: harness
//! configuration and agent instruction files, Git metadata, and the rest of
//! the workspace, each split into created and replaced or removed. A
//! snapshot taken before a run that was never narrowed to what the run
//! changed is counted apart as unsettled. It never prints a path. A person who wants the paths reads
//! them with `hol-guard undo`, which can also restore them.

use std::collections::BTreeMap;
use std::path::Path;

use guard_command::steers_harness;
use guard_undo_journal::record::{components, decode, CallRecord, Origin, Prior};
use guard_undo_journal::store::{Journal, Session};
use serde::Serialize;
use serde_json::{json, Value};

/// The most calls one session lists. The session totals still count every
/// call, and `unlisted` says how many were left out.
pub(crate) const MAX_LISTED_CALLS: usize = 200;

/// A path's class in the summary. Git metadata is its own class whether it
/// sits under a separately journaled Git root or inside the workspace.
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
    if parts.iter().any(|part| part == ".git") {
        "repository_metadata"
    } else if steers_harness(parts.iter().map(String::as_str)) {
        "harness_configuration"
    } else {
        "workspace"
    }
}

/// Paths of one class: how many a call created, and how many it replaced or
/// removed.
#[derive(Clone, Copy, Default, Serialize)]
struct Split {
    created: u64,
    replaced: u64,
}

impl Split {
    fn add(&mut self, other: Split) {
        self.created += other.created;
        self.replaced += other.replaced;
    }
}

/// One contained call: every record it wrote, across its roots and its
/// launches, counted by class.
#[derive(Default)]
struct Call {
    at: u64,
    paths: BTreeMap<&'static str, Split>,
    /// Paths a snapshot kept before its run that settling never narrowed:
    /// still restorable, but not known to be changed.
    unsettled: u64,
}

impl Call {
    fn add(&mut self, record: &CallRecord) {
        if self.at == 0 || record.created_at < self.at {
            self.at = record.created_at;
        }
        if record.provisional {
            self.unsettled += record.entries.len() as u64;
            return;
        }
        for kept in &record.entries {
            let split = self.paths.entry(class(record, &kept.path)).or_default();
            match kept.prior {
                Prior::Absent => split.created += 1,
                _ => split.replaced += 1,
            }
        }
    }

    fn total(&self) -> Split {
        let mut total = Split::default();
        for split in self.paths.values() {
            total.add(*split);
        }
        total
    }
}

fn session_changes(session: &Session) -> Value {
    // A call's records share its group; a record without one is its own call.
    let mut calls: BTreeMap<&str, Call> = BTreeMap::new();
    for record in session.calls.iter().filter(|r| r.origin == Origin::Run) {
        let key = record.group.as_deref().unwrap_or(record.call.as_str());
        calls.entry(key).or_default().add(record);
    }
    let mut paths: BTreeMap<&'static str, Split> = BTreeMap::new();
    let (mut total, mut unsettled) = (Split::default(), 0u64);
    let mut ordered: Vec<(&str, Call)> = calls.into_iter().collect();
    ordered.sort_by_key(|(key, call)| (call.at, *key));
    let mut listed = Vec::new();
    for (key, call) in &ordered {
        for (name, split) in &call.paths {
            paths.entry(name).or_default().add(*split);
        }
        let sum = call.total();
        total.add(sum);
        unsettled += call.unsettled;
        if listed.len() < MAX_LISTED_CALLS {
            listed.push(json!({
                "call": key,
                "at": call.at,
                "paths": call.paths,
                "created": sum.created,
                "replaced": sum.replaced,
                "unsettled": call.unsettled,
            }));
        }
    }
    // When the latest call began, in seconds, so a session with no connection still sorts by time.
    let last_at = ordered.iter().map(|(_, call)| call.at).max().unwrap_or(0);
    json!({
        "calls": ordered.len(),
        "last_at": last_at,
        "paths": paths,
        "created": total.created,
        "replaced": total.replaced,
        "unsettled": unsettled,
        "listed": listed,
        "unlisted": ordered.len().saturating_sub(MAX_LISTED_CALLS),
    })
}

/// Each journal session's changes, keyed by the journal's session digest.
/// No journal, or one that cannot be read, gives none: the summary reports
/// what it could read and never creates a journal to read it.
pub(crate) fn by_session(home: &Path) -> BTreeMap<String, Value> {
    if !home.join("journal").join("v1").join("sessions").is_dir() {
        return BTreeMap::new();
    }
    let Ok(sessions) = Journal::open_existing(home).and_then(|journal| journal.sessions()) else {
        return BTreeMap::new();
    };
    sessions
        .iter()
        .map(|session| (session.digest.clone(), session_changes(session)))
        .filter(|(_, changes)| changes["calls"].as_u64().unwrap_or(0) > 0)
        .collect()
}

/// The journal digest a session id maps to. The id is trimmed the way the
/// contained run and the egress session trim it.
pub(crate) fn digest(session: &str) -> String {
    Journal::session_digest(session.trim())
}

/// The journal session a broker session's records name.
pub(crate) fn journal(session: &str) -> Option<String> {
    Some(digest(session))
}

#[cfg(test)]
#[path = "effects_changes_tests.rs"]
mod tests;
