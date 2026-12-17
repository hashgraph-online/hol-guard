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
    /// A package artifact with no verdict that lets it pass yet: unknown,
    /// published too recently, or a verdict for other bytes (GSB-T180).
    PackageHeld,
    /// A package artifact with a bad verdict, or other bytes than the
    /// lockfile pins (GSB-T184).
    PackageBlocked,
    /// A request to a mediated registry that is not a download: publish,
    /// login, token, owner or audit traffic.
    RegistryWrite,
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
            Refusal::PackageHeld => "broker_package_held",
            Refusal::PackageBlocked => "broker_package_blocked",
            Refusal::RegistryWrite => "broker_registry_write",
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
    /// A pinned host reached from a box that holds a leased secret value:
    /// the broker terminates TLS, refuses a request that carries the value,
    /// and sends any other on as the box wrote it, its headers included, as
    /// the tunnel it replaces would have (GSB-T072).
    Screened(PinSource),
    /// An unknown host under the web-read rule: the broker terminates TLS and
    /// admits only bounded `GET` and `HEAD` requests with no body.
    WebRead,
    /// The git outbox's own name for a local remote: the broker answers it
    /// and nothing leaves.
    Outbox,
    /// A package registry while the session mediates packages: the broker
    /// terminates TLS, admits only downloads, and hands on an artifact only
    /// once its verdict lets it pass (GSB-T180).
    Registry(PinSource),
    /// The box self-check's own host: the broker answers a plain-HTTP
    /// request to it, and refuses a tunnel (GSB-T077).
    SelfCheck,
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
    /// Workspace secrets the box holds as placeholders, by the host each is
    /// exchanged at (GSB-T192). The gate names each host, so it is pinned.
    pub exchanges: crate::exchange::Exchanges,
    /// The cloud action packs' HTTP actions, which name the effect class of
    /// a request they match (GSB-T101).
    pub packs: std::sync::Arc<crate::http_effect::PackCatalog>,
    /// The saved answers a held effect is checked against before it is held,
    /// and where its review is recorded (GSB-T111). `None` holds every held
    /// effect and records nothing.
    pub release: Option<std::sync::Arc<dyn crate::effect_release::EffectRelease>>,
    /// Package knowledge, when this session's installs are mediated.
    pub packages: Option<std::sync::Arc<crate::registry_verdict::Packages>>,
    /// The effect policy every class this session's requests take is read
    /// against (GSB-T160). Empty leaves each class at its tier's default.
    pub effect_policy: std::sync::Arc<guard_contracts::EffectPolicySet>,
}

/// The registry source a download from `host` is checked under, when the
/// session checks package downloads and lends no credential for it.
fn registry_route(context: &Context, host: &Host) -> Option<PinSource> {
    let source = context.pins.source(host)?;
    (context.packages.is_some()
        && (mediated(source, host)
            || (source == PinSource::ReadCatalog && context.pins.registry(host)))
        && !context.credentials.lends_for(host))
    .then_some(source)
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
    if destination.host == crate::self_check::host() {
        return Route::SelfCheck;
    }
    if destination.host == Host::Name(crate::outbox_remote::OUTBOX_HOST.to_owned()) {
        return match (&context.outbox, destination.port) {
            (Some(_), 443) => Route::Outbox,
            _ => Route::Deny(Refusal::UnknownHost),
        };
    }
    // The cloud key pair goes only to the provider's own endpoints, on 443,
    // where the broker reads and signs each request itself.
    if context.credentials.lends_cloud() && crate::cloud_lend::api_host(&destination.host) {
        return if destination.port == 443 {
            Route::Credential(PinSource::CloudConfiguration)
        } else {
            Route::Deny(Refusal::HeldEffect)
        };
    }
    // The cluster credential goes only to its server, on the server's own
    // port, where the broker reads each request (GSB-T221).
    if let Some(cluster) = context
        .credentials
        .cluster()
        .filter(|cluster| cluster.host() == &destination.host)
    {
        return if destination.port == cluster.port() {
            Route::Credential(PinSource::ClusterConfiguration)
        } else {
            Route::Deny(Refusal::HeldEffect)
        };
    }
    // The database is the broker's to dial: a box that names it directly is
    // asking to skip the statement screen (GSB-T222).
    if context
        .credentials
        .database()
        .is_some_and(|database| database.host() == &destination.host)
    {
        return Route::Deny(Refusal::HeldEffect);
    }
    // A registry the broker checks downloads from keeps that check even when
    // the gate binds a workspace secret to it: the registry route exchanges
    // the placeholder too.
    if let Some(source) = registry_route(context, &destination.host) {
        return Route::Registry(source);
    }
    // A host the gate binds a workspace secret to is read on 443, so the
    // broker sees where it exchanges the placeholder. A lent credential for
    // the same host keeps its own route.
    if destination.port == 443
        && context.exchanges.binds(&destination.host)
        && !context.credentials.lends_for(&destination.host)
    {
        let source = context.pins.source(&destination.host);
        return Route::Credential(source.unwrap_or(PinSource::SecretDestination));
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
        if source == PinSource::RepositorySubmodule {
            // The repository proposed this host in `.gitmodules`. A fetch
            // POST carries whatever the box writes, so with nothing lent the
            // host keeps the unknown-host rule: reads in the standard
            // profile, nothing in the strict one.
            return unknown_host(context.profile);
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
        // A box that holds a leased secret value gets no blind tunnel to a
        // remote host: on 443 the broker reads each request and refuses one
        // that carries the value, and any other port is refused (GSB-T072).
        // A pinned loopback service is answered above and stays a tunnel.
        if context.credentials.holds_lease() {
            return if destination.port == 443 {
                Route::Screened(source)
            } else {
                Route::Deny(Refusal::HeldEffect)
            };
        }
        return Route::Tunnel(source);
    }
    unknown_host(context.profile)
}

/// The route for a host nothing the person chose names.
fn unknown_host(profile: Profile) -> Route {
    match profile {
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

/// Package registries the read-host catalog names, whose downloads are
/// mediated. A registry the person or the project configures is mediated
/// whatever its name.
const PACKAGE_HOSTS: &[&str] = &[
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "registry.npmmirror.com",
    "pypi.org",
    "files.pythonhosted.org",
];

/// Whether the read-host catalog names `host` as a package registry.
pub(crate) fn package_host(host: &Host) -> bool {
    matches!(host, Host::Name(name) if PACKAGE_HOSTS.contains(&name.as_str()))
}

fn mediated(source: PinSource, host: &Host) -> bool {
    match source {
        PinSource::UserRegistry | PinSource::ProjectRegistry => true,
        PinSource::ReadCatalog => package_host(host),
        _ => false,
    }
}

/// The one-sentence answer a box client sees for a refusal. No link, no
/// approval, no wait (the same rule as every in-box denial note).
pub fn refusal_text(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::GuardService | Refusal::LocalService => {
            "HOL Guard's sandbox does not reach local services the project has not declared."
        }
        Refusal::RawAddress => "HOL Guard's sandbox reaches the network by host name only.",
        Refusal::UnknownHost => {
            "HOL Guard's strict sandbox reaches only hosts this project uses."
        }
        Refusal::WebReadMethod | Refusal::WebReadBody | Refusal::WebReadTarget => {
            "HOL Guard's sandbox sends only short GET and HEAD requests to hosts this project does not use."
        }
        Refusal::WebReadBudget => {
            "HOL Guard's sandbox has used this session's allowance for hosts this project does not use."
        }
        Refusal::InternalAddress => {
            "HOL Guard's sandbox does not reach private network addresses."
        }
        Refusal::Unresolved => "HOL Guard's sandbox could not resolve that host name.",
        Refusal::BadRequest => "HOL Guard's sandbox could not read that request.",
        Refusal::ProxyIdentity => "HOL Guard's sandbox proxy did not recognize this session.",
        Refusal::Busy => "HOL Guard's sandbox proxy is busy; try again shortly.",
        Refusal::Upstream => "HOL Guard's sandbox could not reach that host.",
        Refusal::KnownSecret => {
            "HOL Guard's sandbox does not send a credential it holds for this run anywhere but where it lends it."
        }
        Refusal::HeldEffect => {
            "HOL Guard's sandbox does not make this change to a remote from inside a contained run."
        }
        Refusal::UnpinnedEffect => {
            "HOL Guard's sandbox only reads from hosts this project does not use."
        }
        Refusal::RequestBody => "HOL Guard's sandbox could not check that request body.",
        Refusal::PackageHeld => {
            "HOL Guard is holding this package for the person to review: it is new to this project, published recently, or not yet known to be safe."
        }
        Refusal::PackageBlocked => {
            "HOL Guard blocked this package: it is known to be malicious, or the registry served different contents than the lockfile pins."
        }
        Refusal::RegistryWrite => {
            "HOL Guard's sandbox only downloads from package registries; publishing and account changes happen outside the box."
        }
        Refusal::AuditUnavailable => "HOL Guard's sandbox could not record that connection.",
    }
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
