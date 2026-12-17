//! What the broker records about each connection.
//!
//! One event per proxied connection. A pinned host is named, because the pin
//! itself came from the project. An unknown host is recorded only as a short
//! digest so the audit log does not collect the hosts an agent browsed. No
//! path, query, header or body is ever recorded.

use std::net::{IpAddr, Ipv4Addr};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::host::{Destination, Host};
use crate::pins::PinSource;
use crate::policy::{Refusal, Route};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Event {
    pub session: String,
    pub route: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<PinSource>,
    pub host: String,
    pub port: u16,
    pub sent: u64,
    pub received: u64,
    /// The local port of the broker's own connection to the destination,
    /// when it made one. A test observer at the destination matches its
    /// peer port against this to tell a brokered request from a direct one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_port: Option<u16>,
    /// The class the git outbox gave a push.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect: Option<&'static str>,
    /// `open` on the record the broker writes before it reaches a
    /// destination (GSB-T152). The record written when the connection ends
    /// carries no phase.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<&'static str>,
}

impl Event {
    /// This event, naming the local port of the connection `upstream`.
    pub fn through(mut self, upstream: &std::net::TcpStream) -> Self {
        self.upstream_port = upstream.local_addr().ok().map(|address| address.port());
        self
    }
}

pub trait Audit: Send + Sync {
    /// Record what happened. A record of something that did not cross, or
    /// that already ended, is evidence only: a failed write is dropped.
    fn record(&self, event: &Event);

    /// Record that the broker is about to reach `event`'s destination, and
    /// say whether the record was kept. The broker reaches nothing it could
    /// not record first (S6). A log that keeps nothing admits everything,
    /// so the default suits a test recorder.
    fn admit(&self, _event: &Event) -> bool {
        true
    }
}

/// Records nothing. For tests.
pub struct NoAudit;

impl Audit for NoAudit {
    fn record(&self, _event: &Event) {}
}

/// The audit of a broker whose log could not open: it records nothing and
/// admits nothing, so no connection crosses unrecorded (S6).
pub struct Unwritable;

impl Audit for Unwritable {
    fn record(&self, _event: &Event) {}

    fn admit(&self, _event: &Event) -> bool {
        false
    }
}

/// Write the opening record for a connection to `destination`, or refuse it
/// when the record cannot be kept. Called before the name is looked up,
/// since the lookup itself sends the name out.
pub fn admit(
    audit: &dyn Audit,
    session: &str,
    route: &Route,
    destination: &Destination,
) -> Result<(), Refusal> {
    opening(audit, session, route, Some(destination))
}

/// Write the opening record for a push to a pinned local repository, or
/// refuse it when the record cannot be kept. Called before `git` starts, so
/// no local repository changes without a record.
pub fn admit_local(audit: &dyn Audit, session: &str) -> Result<(), Refusal> {
    opening(audit, session, &Route::Outbox, None)
}

fn opening(
    audit: &dyn Audit,
    session: &str,
    route: &Route,
    destination: Option<&Destination>,
) -> Result<(), Refusal> {
    let opening = Event {
        phase: Some(OPEN),
        ..event(session, route, destination, 0, 0)
    };
    if audit.admit(&opening) {
        Ok(())
    } else {
        Err(Refusal::AuditUnavailable)
    }
}

/// The phase of an opening record.
pub const OPEN: &str = "open";

pub fn route_name(route: &Route) -> &'static str {
    match route {
        Route::Tunnel(_) => "tunnel",
        Route::Credential(_) => "credential",
        Route::Screened(_) => "screened",
        Route::WebRead => "web-read",
        Route::Outbox => "outbox",
        Route::Registry(_) => "registry",
        Route::Deny(_) => "deny",
    }
}

pub fn route_source(route: &Route) -> Option<PinSource> {
    match route {
        Route::Tunnel(source)
        | Route::Credential(source)
        | Route::Screened(source)
        | Route::Registry(source) => Some(*source),
        Route::WebRead | Route::Outbox | Route::Deny(_) => None,
    }
}

/// The documentation address a session's egress self-check asks the
/// broker for. Nothing on the internet answers on it.
pub const SELF_CHECK_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// What the audit log names that address, so a reader can tell the
/// self-check's refusal from one a run earned.
pub const SELF_CHECK_HOST: &str = "self-check";

/// The host as the audit log names it.
pub fn audit_host(destination: Option<&Destination>, pinned: bool) -> String {
    match destination {
        None => "unparsed".to_owned(),
        Some(Destination {
            host: Host::Address(IpAddr::V4(address)),
            ..
        }) if *address == SELF_CHECK_V4 => SELF_CHECK_HOST.to_owned(),
        Some(destination) if pinned || destination.host.is_local() => destination.host.to_string(),
        Some(Destination {
            host: Host::Address(_),
            ..
        }) => "address".to_owned(),
        Some(destination) => {
            let digest = Sha256::digest(destination.host.to_string().as_bytes());
            format!("unknown:{}", hex::encode(&digest[..6]))
        }
    }
}

pub fn event(
    session: &str,
    route: &Route,
    destination: Option<&Destination>,
    sent: u64,
    received: u64,
) -> Event {
    let source = route_source(route);
    Event {
        session: session.to_owned(),
        route: route_name(route),
        refusal: match route {
            Route::Deny(refusal) => Some(refusal.code()),
            _ => None,
        },
        source,
        host: audit_host(destination, source.is_some() || *route == Route::Outbox),
        port: destination.map_or(0, |destination| destination.port),
        sent,
        received,
        upstream_port: None,
        effect: None,
        phase: None,
    }
}

pub fn refusal_event(session: &str, refusal: Refusal, destination: Option<&Destination>) -> Event {
    event(session, &Route::Deny(refusal), destination, 0, 0)
}

/// The route of the record that links a broker session to the undo-journal
/// session it serves. It reaches nothing.
pub const JOURNAL_ROUTE: &str = "journal";
/// What the link record's host starts with; the journal digest follows.
pub const JOURNAL_PREFIX: &str = "journal:";

/// The record that says broker session `session` serves the journal session
/// with digest `journal`, so the effect summary can show a call's
/// connections beside the files it changed. The digest is the journal's own
/// session name, never the harness session id.
pub fn journal_link(session: &str, journal: &str) -> Event {
    Event {
        session: session.to_owned(),
        route: JOURNAL_ROUTE,
        refusal: None,
        source: None,
        host: format!("{JOURNAL_PREFIX}{journal}"),
        port: 0,
        sent: 0,
        received: 0,
        upstream_port: None,
        effect: None,
        phase: None,
    }
}

/// The event for a push the outbox holds without reading its effect: it
/// carries the unknown class, like a held request the broker cannot classify.
pub fn held_unknown_event(session: &str, destination: Option<&Destination>) -> Event {
    Event {
        effect: Some(crate::http_effect::UNKNOWN),
        ..refusal_event(session, Refusal::HeldEffect, destination)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_self_check_address_is_named_apart_from_other_addresses() {
        let at = |address: Ipv4Addr| Destination {
            host: Host::Address(IpAddr::V4(address)),
            port: 443,
        };
        assert_eq!(audit_host(Some(&at(SELF_CHECK_V4)), false), SELF_CHECK_HOST);
        assert_eq!(
            audit_host(Some(&at(Ipv4Addr::new(192, 0, 2, 2))), false),
            "address"
        );
    }

    #[test]
    fn unknown_hosts_are_recorded_as_a_digest() {
        let destination = Destination::parse_authority("unknown.example.test:443").unwrap();
        let recorded = event("s", &Route::WebRead, Some(&destination), 10, 20);
        assert!(recorded.host.starts_with("unknown:"));
        assert!(!recorded.host.contains("example"));
        assert_eq!(recorded.route, "web-read");
    }

    #[test]
    fn pinned_hosts_are_named() {
        let destination = Destination::parse_authority("code.example.test:443").unwrap();
        let recorded = event(
            "s",
            &Route::Tunnel(PinSource::RepositoryRemote),
            Some(&destination),
            1,
            2,
        );
        assert_eq!(recorded.host, "code.example.test");
        assert_eq!(recorded.source, Some(PinSource::RepositoryRemote));
    }

    #[test]
    fn refusals_carry_their_code() {
        let recorded = refusal_event("s", Refusal::RawAddress, None);
        assert_eq!(recorded.refusal, Some("broker_raw_address"));
        assert_eq!(recorded.host, "unparsed");
    }
}
