//! Where a box connection goes (GSB-T069, T072, T073).
//!
//! The decision is a pure function of the session's pins, its profile, the
//! hosts the broker lends a credential to, and the destination. It never
//! looks at the box, so nothing the box writes changes it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::credential::Credentials;
use crate::host::{Destination, Host};
use crate::pins::{PinSource, Pins};

/// The session profile. `Strict` denies every host that is not pinned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    #[default]
    Standard,
    Strict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Refusal {
    /// The approval center, Guard's sockets, or the broker itself.
    GuardService,
    /// A local port the user has not pinned as a development service.
    LocalService,
    /// A raw IP address that is not local. Clients reach the network by name.
    RawAddress,
    /// The strict profile and a host that is not pinned.
    UnknownHost,
    /// A request to an unknown host that is not a bounded `GET` or `HEAD`.
    WebReadMethod,
    WebReadBody,
    WebReadTarget,
    /// The session spent its outbound budget for unknown hosts.
    WebReadBudget,
    /// A name that resolves to a private or local address.
    InternalAddress,
    /// The name did not resolve, or resolved to nothing usable.
    Unresolved,
    /// A malformed or oversize request head, or a bad session credential.
    BadRequest,
    ProxyIdentity,
    /// The broker is at its connection limit.
    Busy,
    /// The upstream did not answer in time or refused.
    Upstream,
    /// A request that carries a value the broker lends for this session.
    KnownSecret,
    /// A held effect, such as a push, which a box does not make itself.
    HeldEffect,
    /// A request to a host nobody pinned that a cloud action pack names as
    /// anything but a read.
    UnpinnedEffect,
    /// A request body over the bound, or in a framing or encoding the
    /// known-secret filter cannot read.
    RequestBody,
    /// The audit log could not keep the record of a connection, so the
    /// broker does not make it (S6).
    AuditUnavailable,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::GuardService => "broker_guard_service",
            Refusal::LocalService => "broker_local_service",
            Refusal::RawAddress => "broker_raw_address",
            Refusal::UnknownHost => "broker_unknown_host",
            Refusal::WebReadMethod => "broker_web_read_method",
            Refusal::WebReadBody => "broker_web_read_body",
            Refusal::WebReadTarget => "broker_web_read_target",
            Refusal::WebReadBudget => "broker_web_read_budget",
            Refusal::InternalAddress => "broker_internal_address",
            Refusal::Unresolved => "broker_unresolved",
            Refusal::BadRequest => "broker_bad_request",
            Refusal::ProxyIdentity => "broker_proxy_identity",
            Refusal::Busy => "broker_busy",
            Refusal::Upstream => "broker_upstream",
            Refusal::KnownSecret => "broker_known_secret",
            Refusal::HeldEffect => "broker_held_effect",
            Refusal::UnpinnedEffect => "broker_unpinned_effect",
            Refusal::RequestBody => "broker_request_body",
            Refusal::AuditUnavailable => "broker_audit_unavailable",
        }
    }
}

/// How the broker carries a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// Bytes pass through untouched. The client verifies the host itself.
    Tunnel(PinSource),
    /// The broker terminates TLS with the box authority because it lends a
    /// credential to this host and must see what it lends it to, or because
    /// the host is a repository remote and a push to it must reach the
    /// outbox even when nothing is lent.
    Credential(PinSource),
    /// An unknown host under the web-read rule: the broker terminates TLS and
    /// admits only bounded `GET` and `HEAD` requests with no body.
    WebRead,
    /// The git outbox's own name for a local remote: the broker answers it
    /// and nothing leaves.
    Outbox,
    Deny(Refusal),
}

/// The fixed facts a route decision needs besides the destination.
#[derive(Clone, Debug, Default)]
pub struct Context {
    pub profile: Profile,
    pub pins: Pins,
    /// Credentials the broker lends this session, by host. A credential
    /// host is lent to only when it is pinned as well, and only on 443.
    pub credentials: Credentials,
    /// Local ports that belong to Guard: the approval center, the daemon and
    /// the broker's own listener. These are refused even if pinned.
    pub reserved_ports: BTreeSet<u16>,
    /// The git outbox, when pushes from this session go through it.
    pub outbox: Option<std::sync::Arc<crate::outbox::Outbox>>,
    /// The cloud action packs' HTTP actions, which name the effect class of
    /// a request they match (GSB-T101).
    pub packs: std::sync::Arc<crate::http_effect::PackCatalog>,
    /// The saved answers a held effect is checked against before it is held,
    /// and where its review is recorded (GSB-T111). `None` holds every held
    /// effect and records nothing.
    pub release: Option<std::sync::Arc<dyn crate::effect_release::EffectRelease>>,
}

pub fn route(context: &Context, destination: &Destination) -> Route {
    if destination.host.is_local() {
        if context.reserved_ports.contains(&destination.port) {
            return Route::Deny(Refusal::GuardService);
        }
        return match context.pins.service(destination.port) {
            Some(source) => Route::Tunnel(source),
            None => Route::Deny(Refusal::LocalService),
        };
    }
    if matches!(destination.host, Host::Address(_)) {
        return Route::Deny(Refusal::RawAddress);
    }
    if destination.host == Host::Name(crate::outbox_remote::OUTBOX_HOST.to_owned()) {
        return match (&context.outbox, destination.port) {
            (Some(_), 443) => Route::Outbox,
            _ => Route::Deny(Refusal::UnknownHost),
        };
    }
    if let Some(source) = context.pins.source(&destination.host) {
        let lends = destination.port == 443 && context.credentials.lends_for(&destination.host);
        if source == PinSource::ProjectRegistry {
            // A file the repository carries named this host: package reads
            // work, and nothing goes up to it (GSB-T067). When the person's
            // own configuration holds a token for it, the credential rule
            // reads each request, lends the token to reads and holds a
            // publish.
            return if lends {
                Route::Credential(source)
            } else {
                Route::WebRead
            };
        }
        if lends {
            return Route::Credential(source);
        }
        if source == PinSource::RepositoryRemote {
            // A push to a repository remote leaves through the outbox or
            // not at all, whether or not a credential is lent: on 443 the
            // broker reads each request, and any other port is a channel it
            // cannot read, so it is refused.
            return if destination.port == 443 {
                Route::Credential(source)
            } else {
                Route::Deny(Refusal::HeldEffect)
            };
        }
        return Route::Tunnel(source);
    }
    match context.profile {
        Profile::Strict => Route::Deny(Refusal::UnknownHost),
        Profile::Standard => Route::WebRead,
    }
}

/// The longest request target the web-read rule admits.
pub const MAX_WEB_READ_TARGET: usize = 2048;

/// The web-read rule for one request to an unknown host. `body` is whether
/// the request carries any body at all, by length or by chunked encoding.
pub fn web_read(method: &str, target_len: usize, body: bool) -> Result<(), Refusal> {
    if method != "GET" && method != "HEAD" {
        return Err(Refusal::WebReadMethod);
    }
    if body {
        return Err(Refusal::WebReadBody);
    }
    if target_len > MAX_WEB_READ_TARGET {
        return Err(Refusal::WebReadTarget);
    }
    Ok(())
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
