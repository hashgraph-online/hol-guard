//! What `hol-guard effects` reads out of the broker's audit log (GSB-T153,
//! GSB-T154, GSB-T156).
//!
//! The log already holds no path, query, header or body, and names an
//! unknown host only by a digest. The session summary counts what each
//! session's connections did. The export is for an organization's own log
//! sink: it keeps the shape of every record and replaces each session and
//! named host with a digest, so one host or session still reads as one, and
//! drops the chain fields and local port numbers that only mean something on
//! this machine.

use std::collections::BTreeMap;
use std::path::Path;

use guard_egress_broker::audit::{JOURNAL_PREFIX, JOURNAL_ROUTE};
use guard_egress_broker::audit_chain;
use guard_egress_broker::audit_log::MAX_AUDIT_BYTES;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::effects_changes;

pub(crate) const SCHEMA: &str = "guard-effects-cli.v1";
const EXPORT_SCHEMA: &str = "guard-effect-export.v1";
/// Routes on which the broker reached a destination.
const CROSSING_ROUTES: [&str; 6] = [
    "tunnel",
    "credential",
    "screened",
    "web-read",
    "registry",
    "outbox",
];

fn records(home: &Path) -> Vec<Map<String, Value>> {
    audit_chain::records(home, MAX_AUDIT_BYTES)
}

fn text<'a>(record: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    record.get(name).and_then(Value::as_str)
}

fn number(record: &Map<String, Value>, name: &str) -> u64 {
    record.get(name).and_then(Value::as_u64).unwrap_or(0)
}

/// Each session's connections, counted: crossings by route, refusals and
/// held effects by code, bytes each way, and the hosts reached. Opening
/// records are not counted: each connection's closing record is. Each
/// session also carries what its contained calls changed on disk, counted by
/// class from the undo journal.
pub(crate) fn summary(home: &Path, only: Option<&str>) -> Value {
    #[derive(Default)]
    struct Session {
        first_ms: u64,
        last_ms: u64,
        crossings: BTreeMap<String, u64>,
        refusals: BTreeMap<String, u64>,
        effects: BTreeMap<String, u64>,
        hosts: BTreeMap<String, u64>,
        sent: u64,
        received: u64,
    }
    let mut sessions: BTreeMap<String, Session> = BTreeMap::new();
    // The broker names its session with an id of its own; a link record says
    // which journal session it served (`audit::JOURNAL_ROUTE`).
    let mut links: BTreeMap<String, String> = BTreeMap::new();
    for record in records(home) {
        if text(&record, "route") == Some(JOURNAL_ROUTE) {
            if let (Some(id), Some(journal)) = (
                text(&record, "session"),
                text(&record, "host").and_then(|host| host.strip_prefix(JOURNAL_PREFIX)),
            ) {
                links.insert(id.to_owned(), journal.to_owned());
            }
            continue;
        }
        if record.contains_key("phase") {
            continue;
        }
        let id = text(&record, "session").unwrap_or("").to_owned();
        if only.is_some_and(|only| only != id) {
            continue;
        }
        let session = sessions.entry(id).or_default();
        let at = number(&record, "at_ms");
        if session.first_ms == 0 {
            session.first_ms = at;
        }
        session.last_ms = at;
        if let Some(refusal) = text(&record, "refusal") {
            *session.refusals.entry(refusal.to_owned()).or_default() += 1;
        } else if let Some(route) = text(&record, "route").filter(|r| CROSSING_ROUTES.contains(r)) {
            *session.crossings.entry(route.to_owned()).or_default() += 1;
            let host = text(&record, "host").unwrap_or("unparsed");
            *session.hosts.entry(host.to_owned()).or_default() += 1;
        }
        if let Some(effect) = text(&record, "effect") {
            *session.effects.entry(effect.to_owned()).or_default() += 1;
        }
        session.sent += number(&record, "sent");
        session.received += number(&record, "received");
    }
    let journal_of = |id: &str| {
        links
            .get(id)
            .cloned()
            .unwrap_or_else(|| effects_changes::digest(id))
    };
    let mut changes = effects_changes::by_session(home);
    if let Some(only) = only {
        // A session is selected by its id, or by the journal digest the
        // summary shows for a session that made no connection.
        let named = journal_of(only);
        changes.retain(|journal, _| *journal == named || journal == only);
        if changes.contains_key(&named) {
            sessions.entry(only.to_owned()).or_default();
        }
    }
    let mut sessions: Vec<Value> = sessions
        .into_iter()
        .map(|(id, session)| {
            let journaled = changes.remove(&journal_of(&id));
            json!({
                "session": id,
                "first_ms": session.first_ms,
                "last_ms": session.last_ms,
                "crossings": session.crossings,
                "refusals": session.refusals,
                "effects": session.effects,
                "hosts": session.hosts,
                "sent": session.sent,
                "received": session.received,
                "changes": journaled,
            })
        })
        .collect();
    // A session that changed files but made no connection is named only by
    // its journal digest: the journal keeps no session id.
    sessions.extend(changes.into_iter().map(
        |(journal, journaled)| json!({"session": "", "journal": journal, "changes": journaled}),
    ));
    json!({"schema": SCHEMA, "status": "ok", "sessions": sessions})
}

/// The chain check, as a report; whether it held.
pub(crate) fn verify(home: &Path) -> (Value, bool) {
    match audit_chain::verify(home, MAX_AUDIT_BYTES) {
        None => (
            json!({"schema": SCHEMA, "status": "ok", "records": 0}),
            true,
        ),
        Some(verified) => {
            let held = verified.broken.is_none();
            let mut report = json!({
                "schema": SCHEMA,
                "status": if held { "ok" } else { "broken" },
            });
            if let (Value::Object(report), Ok(Value::Object(found))) =
                (&mut report, serde_json::to_value(&verified))
            {
                report.extend(found);
            }
            (report, held)
        }
    }
}

fn digest(kind: &str, value: &str) -> String {
    let digest = Sha256::digest(format!("{kind}\0{value}").as_bytes());
    format!("{kind}:{}", hex::encode(&digest[..8]))
}

/// The export's form of a host: a local service stays `local`, a host the
/// log already reduced stays as it is, and a named host becomes a digest.
fn export_host(host: &str) -> String {
    match host {
        "unparsed" | "address" => host.to_owned(),
        _ if host.starts_with("unknown:") => host.to_owned(),
        "localhost" | "127.0.0.1" | "[::1]" => "local".to_owned(),
        _ => digest("host", host),
    }
}

/// One export line per record, oldest first.
pub(crate) fn export(home: &Path) -> Vec<Value> {
    const KEPT: [&str; 7] = [
        "route", "refusal", "effect", "phase", "port", "sent", "received",
    ];
    records(home)
        .into_iter()
        .map(|record| {
            let mut line = Map::new();
            line.insert("schema".to_owned(), EXPORT_SCHEMA.into());
            line.insert("at_ms".to_owned(), number(&record, "at_ms").into());
            line.insert("seq".to_owned(), number(&record, "seq").into());
            let session = text(&record, "session").unwrap_or("");
            line.insert("session".to_owned(), digest("session", session).into());
            let host = export_host(text(&record, "host").unwrap_or("unparsed"));
            line.insert("host".to_owned(), host.into());
            for name in KEPT {
                if let Some(value) = record.get(name) {
                    line.insert(name.to_owned(), value.clone());
                }
            }
            Value::Object(line)
        })
        .collect()
}

#[cfg(test)]
#[path = "effects_report_tests.rs"]
mod tests;
