//! Destination pins (GSB-T067).
//!
//! A pin names a host the box may reach without the web-read limits. Pins are
//! derived once, host-side, when a session starts: from the repository's
//! remotes, the registries the project configuration names, the harness's
//! provider hosts and the read-host catalog. The broker keeps the set it was
//! given. Nothing the box writes later, a changed remote included, reaches it.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::host::Host;

/// Where a pin came from. The source is recorded on every audit line so a
/// reviewer can tell a catalog host from a remote the project declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PinSource {
    RepositoryRemote,
    /// The URL of a submodule someone initialized in the repository.
    /// `git submodule init` copies it from `.gitmodules`, a file the
    /// repository carries, so the host is read under the git rule on 443
    /// alone: nothing is lent to it and a push to it is held.
    RepositorySubmodule,
    /// A registry the user's own package-manager configuration names.
    UserRegistry,
    /// A registry a file in the workspace names. A repository can carry
    /// that file, so the host is read under the web-read rule and never
    /// tunnelled: it gets no body, no method but `GET` and `HEAD`, and no
    /// port of its own choosing.
    ProjectRegistry,
    HarnessProvider,
    ReadCatalog,
    DevelopmentService,
    /// One of the cloud provider's own API endpoints, reached with the key
    /// pair the person's cloud CLI configuration holds (GSB-T220). Never a
    /// pin: the broker names the endpoints itself, by their shape.
    CloudConfiguration,
    /// The cluster API server the person's own cluster client configuration
    /// names (GSB-T221), on that server's port alone.
    ClusterConfiguration,
    /// The database the person's own password file names (GSB-T222). The
    /// broker dials it itself; a box never reaches it directly.
    DatabaseConfiguration,
    /// The person's own container engine socket (GSB-T223). The broker
    /// reaches it itself; a box never reaches it directly.
    ContainerEngine,
    /// A host the gate binds a workspace secret to (GSB-T192).
    SecretDestination,
}

/// The pin set of one session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pins {
    hosts: BTreeMap<Host, PinSource>,
    /// Loopback ports the user pinned as development services (T073). A
    /// box never reaches another local port through the broker.
    services: BTreeMap<u16, PinSource>,
    /// Hosts a registry setting names, whatever source a host keeps. A host
    /// that is both a repository remote and a package registry keeps its
    /// remote source, and its package downloads are still judged.
    registries: BTreeSet<Host>,
}

/// The most pins one session holds. A project that declares more than this
/// gets the first ones in source order; the rest fall to the web-read rule.
pub const MAX_PINS: usize = 256;

/// What a session starts from. Each field is raw text the host read: remote
/// URLs as git prints them, registry URLs from project configuration, and
/// host names from the harness profile and the catalog.
#[derive(Clone, Debug, Default)]
pub struct PinInputs {
    pub remotes: Vec<String>,
    /// URLs of the submodules someone initialized.
    pub submodules: Vec<String>,
    pub user_registries: Vec<String>,
    pub project_registries: Vec<String>,
    pub provider_hosts: Vec<String>,
    pub catalog_hosts: Vec<String>,
    pub development_ports: Vec<u16>,
}

impl Pins {
    /// Derive a session's pins. An entry that names no plain host is
    /// skipped; a local host is never pinned by name, only by port.
    pub fn derive(inputs: &PinInputs) -> Self {
        let mut pins = Pins::default();
        for remote in &inputs.remotes {
            if let Some(host) = remote_host(remote) {
                pins.add(host, PinSource::RepositoryRemote);
            }
        }
        for registry in &inputs.user_registries {
            if let Some(host) = url_host(registry) {
                pins.add_registry(&host);
                pins.add(host, PinSource::UserRegistry);
            }
        }
        for name in &inputs.provider_hosts {
            if let Some(host) = Host::parse(name) {
                pins.add(host, PinSource::HarnessProvider);
            }
        }
        for name in &inputs.catalog_hosts {
            if let Some(host) = Host::parse(name) {
                pins.add(host, PinSource::ReadCatalog);
            }
        }
        // After every source the person chose, so a host they named keeps
        // its own source.
        for submodule in &inputs.submodules {
            if let Some(host) = remote_host(submodule) {
                pins.add(host, PinSource::RepositorySubmodule);
            }
        }
        // Last, so a host any other source names keeps that source.
        for registry in &inputs.project_registries {
            if let Some(host) = url_host(registry) {
                pins.add_registry(&host);
                pins.add(host, PinSource::ProjectRegistry);
            }
        }
        for port in &inputs.development_ports {
            if *port != 0 && pins.services.len() < MAX_PINS {
                pins.services.insert(*port, PinSource::DevelopmentService);
            }
        }
        pins
    }

    fn add(&mut self, host: Host, source: PinSource) {
        if host.is_local() || matches!(host, Host::Address(_)) {
            // An address pin would let a name that resolves anywhere ride
            // on it, and a local host is a development service or nothing.
            return;
        }
        if self.hosts.len() >= MAX_PINS {
            return;
        }
        self.hosts.entry(host).or_insert(source);
    }

    fn add_registry(&mut self, host: &Host) {
        if matches!(host, Host::Name(_)) && !host.is_local() && self.registries.len() < MAX_PINS {
            self.registries.insert(host.clone());
        }
    }

    /// Whether a registry setting names this host.
    pub fn registry(&self, host: &Host) -> bool {
        self.registries.contains(host)
    }

    pub fn source(&self, host: &Host) -> Option<PinSource> {
        self.hosts.get(host).copied()
    }

    pub fn service(&self, port: u16) -> Option<PinSource> {
        self.services.get(&port).copied()
    }

    pub fn len(&self) -> usize {
        self.hosts.len() + self.services.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn hosts(&self) -> impl Iterator<Item = (&Host, PinSource)> {
        self.hosts.iter().map(|(host, source)| (host, *source))
    }
}

/// The host of a git remote, in any of the spellings git accepts: a URL
/// (`https://`, `ssh://`, `git://`) or the scp-like `user@host:path`. A
/// local path or `file://` remote names no host.
pub fn remote_host(remote: &str) -> Option<Host> {
    let remote = remote.trim();
    if remote.contains("://") {
        return url_host(remote);
    }
    // scp-like syntax: `[user@]host:path`, where the part before the first
    // colon has no slash. A path such as `./a:b` or `/srv/repo` is local.
    let (authority, path) = remote.split_once(':')?;
    if authority.is_empty() || authority.contains('/') || path.starts_with("//") {
        return None;
    }
    // `C:/repos/app` is a Windows drive path, which git treats as local.
    if authority.len() == 1 && authority.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    Host::parse(host)
}

fn url_host(text: &str) -> Option<Host> {
    let parsed = url::Url::parse(text.trim()).ok()?;
    if !matches!(
        parsed.scheme(),
        "https" | "http" | "ssh" | "git" | "git+ssh" | "ssh+git"
    ) {
        return None;
    }
    Host::parse(parsed.host_str()?)
}

#[cfg(test)]
#[path = "pins_tests.rs"]
mod tests;
