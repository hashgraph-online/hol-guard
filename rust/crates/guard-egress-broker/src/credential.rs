//! Credentials the broker lends (GSB-T080, T081).
//!
//! The resident finds a credential on the host and hands it to the session
//! when the session opens. The box never sees it: the broker terminates the
//! box's TLS to the credential's host, reads the request, and adds the
//! credential only to a request the family's rule admits, for a repository
//! the workspace's own remotes name. Every value is
//! also registered with the session's known-secret filter, so a request that
//! carries one anywhere else is refused.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use base64::Engine;
use guard_contracts::CredentialFamilyV1;
use zeroize::Zeroizing;

use crate::code_host::Scope;
use crate::host::Host;
use crate::known_secret::KnownSecrets;

/// One credential, held only in the broker.
pub struct Lent {
    family: CredentialFamilyV1,
    username: Zeroizing<String>,
    secret: Zeroizing<String>,
    /// A token with no user name, sent as `Bearer`.
    bearer: bool,
    /// The path the credential is configured for; requests outside it get
    /// no credential.
    prefix: Option<String>,
    /// For the git family, the repositories on the host the workspace's
    /// remotes name. A fetch of any other repository goes on with no
    /// credential.
    repositories: BTreeSet<String>,
    /// For the cloud family, the session token that goes with a temporary
    /// key pair.
    session_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Lent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Lent")
            .field("family", &self.family)
            .finish_non_exhaustive()
    }
}

impl Lent {
    /// A user name and secret as a credential helper returned them. Refused
    /// when either is empty, either holds a control byte, or the user name
    /// holds the `:` Basic credentials use as a separator.
    pub fn new(family: CredentialFamilyV1, username: String, secret: String) -> Option<Self> {
        let (username, secret) = (Zeroizing::new(username), Zeroizing::new(secret));
        let clean = |text: &str| !text.is_empty() && !text.bytes().any(|b| b.is_ascii_control());
        (clean(&username) && clean(&secret) && !username.contains(':')).then_some(Lent {
            family,
            username,
            secret,
            bearer: family == CredentialFamilyV1::CodeHostApi,
            prefix: None,
            repositories: BTreeSet::new(),
            session_token: None,
        })
    }

    /// A token with no user name, applied as `Authorization: Bearer`.
    pub fn token(family: CredentialFamilyV1, secret: String) -> Option<Self> {
        let secret = Zeroizing::new(secret);
        (!secret.is_empty() && !secret.bytes().any(|b| b.is_ascii_control() || b == b' ')).then(
            || Lent {
                family,
                username: Zeroizing::new(String::new()),
                secret,
                bearer: true,
                prefix: None,
                repositories: BTreeSet::new(),
                session_token: None,
            },
        )
    }

    /// A password the broker signs in with itself, never sent in a header:
    /// spaces are kept, as a passphrase holds them. Refused when empty or
    /// holding a control byte.
    pub fn password(family: CredentialFamilyV1, secret: String) -> Option<Self> {
        let secret = Zeroizing::new(secret);
        (!secret.is_empty() && !secret.bytes().any(|b| b.is_ascii_control())).then(|| Lent {
            family,
            username: Zeroizing::new(String::new()),
            secret,
            bearer: false,
            prefix: None,
            repositories: BTreeSet::new(),
            session_token: None,
        })
    }

    /// A cloud key pair the broker signs requests with, and the session
    /// token of a temporary pair. Refused when a part is empty or holds a
    /// space or control byte.
    pub fn signing(
        access_key: String,
        secret: String,
        session_token: Option<String>,
    ) -> Option<Self> {
        let clean = |text: &str| {
            !text.is_empty() && !text.bytes().any(|b| b.is_ascii_control() || b == b' ')
        };
        let session_token = session_token.map(Zeroizing::new);
        let usable = clean(&access_key)
            && clean(&secret)
            && session_token.as_deref().is_none_or(|token| clean(token));
        usable.then(|| Lent {
            family: CredentialFamilyV1::CloudCli,
            username: Zeroizing::new(access_key),
            secret: Zeroizing::new(secret),
            bearer: false,
            prefix: None,
            repositories: BTreeSet::new(),
            session_token,
        })
    }

    /// A credential the broker presents on its own TLS connection, such as
    /// a cluster client certificate: it adds no header to a request.
    pub(crate) fn presented(family: CredentialFamilyV1) -> Self {
        Lent {
            family,
            username: Zeroizing::new(String::new()),
            secret: Zeroizing::new(String::new()),
            bearer: false,
            prefix: None,
            repositories: BTreeSet::new(),
            session_token: None,
        }
    }

    /// Whether the credential travels in a header the broker adds.
    pub(crate) fn has_header(&self) -> bool {
        !self.secret.is_empty()
    }

    /// The access key id and secret a cloud request is signed with.
    pub(crate) fn key_pair(&self) -> (&str, &str) {
        (self.username.as_str(), self.secret.as_str())
    }

    pub(crate) fn session_token(&self) -> Option<&str> {
        self.session_token.as_deref().map(String::as_str)
    }

    /// Lend only to request paths under `prefix`, which starts and ends
    /// with `/`. Any other prefix is refused.
    pub fn under(mut self, prefix: &str) -> Option<Self> {
        let plain = prefix.starts_with('/')
            && prefix.ends_with('/')
            && !prefix.contains("//")
            && !prefix.split('/').any(|part| part == "." || part == "..")
            && prefix
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"?#%\\".contains(&b));
        plain.then(|| {
            self.prefix = Some(prefix.to_owned());
            self
        })
    }

    pub fn prefix(&self) -> &str {
        self.prefix.as_deref().unwrap_or("/")
    }

    /// Lend only to fetches of these repository paths, as the remotes name
    /// them (`/owner/name` or `/owner/name.git`). With none, a git
    /// credential is lent to nothing.
    pub fn for_repositories<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.repositories = paths
            .into_iter()
            .filter_map(|path| repository_key(path.as_ref()))
            .collect();
        self
    }

    /// Whether the family's own scope admits this request target. A git
    /// credential covers only fetches of the lent repositories. The other
    /// families scope themselves: a registry token by its path prefix in
    /// `registry_use`, the code-host API by its repository scope.
    pub fn covers(&self, target: &str) -> bool {
        if self.family != CredentialFamilyV1::GitHttps {
            return true;
        }
        let path = target.split_once('?').map_or(target, |(path, _)| path);
        let repository = path
            .strip_suffix("/info/refs")
            .or_else(|| path.strip_suffix("/git-upload-pack"));
        repository
            .and_then(repository_key)
            .is_some_and(|key| self.repositories.contains(&key))
    }

    /// Whether a git credential is lent for the repository at `path`, for
    /// any request to it. Another family answers `false`: only a git
    /// credential is lent to a repository.
    pub fn covers_repository(&self, path: &str) -> bool {
        self.family == CredentialFamilyV1::GitHttps
            && repository_key(path).is_some_and(|key| self.repositories.contains(&key))
    }

    pub fn family(&self) -> CredentialFamilyV1 {
        self.family
    }

    /// The `Authorization` header value the broker adds.
    pub(crate) fn authorization(&self) -> Zeroizing<String> {
        if self.bearer {
            return Zeroizing::new(format!("Bearer {}", *self.secret));
        }
        let pair = Zeroizing::new(format!("{}:{}", *self.username, *self.secret));
        Zeroizing::new(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(pair.as_bytes())
        ))
    }
}

/// Every credential one session may lend, by host, the filter built from
/// their values, and the code-host repositories the API family may touch.
#[derive(Clone, Default)]
pub struct Credentials {
    lent: BTreeMap<Host, Arc<Lent>>,
    /// The cloud key pair, lent to every one of the provider's own API
    /// endpoints (`cloud_lend::api_host`) rather than to named hosts.
    cloud: Option<Arc<Lent>>,
    /// The cluster API server, lent to on its own host and port only.
    cluster: Option<Arc<crate::cluster_lend::Cluster>>,
    /// The database the broker signs in to for the box (GSB-T222).
    database: Option<Arc<crate::database_lend::Database>>,
    /// The container engine the broker screens requests to (GSB-T223).
    container: Option<Arc<crate::container_lend::Engine>>,
    known: Arc<KnownSecrets>,
    scope: Arc<Mutex<Scope>>,
    /// The box holds at least one workspace secret as its real value
    /// (GSB-T072), so no connection from it may leave unread.
    leased: bool,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("hosts", &self.lent.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Credentials {
    /// A credential whose secret is too short for the filter to find is not
    /// lent at all: the filter is part of lending it.
    pub fn new(lent: BTreeMap<Host, Lent>) -> Self {
        let mut known = KnownSecrets::default();
        let lent = lent
            .into_iter()
            .filter(|(_, credential)| known.register(credential.secret.as_bytes()))
            .map(|(host, credential)| (host, Arc::new(credential)))
            .collect();
        Credentials {
            lent,
            cloud: None,
            cluster: None,
            database: None,
            container: None,
            known: Arc::new(known),
            scope: Arc::default(),
            leased: false,
        }
    }

    /// Lend `cloud`, a key pair from `Lent::signing`, to the provider's API
    /// endpoints. Like any credential it is lent only when the filter can
    /// find its secret, and its session token too when it has one. Call it
    /// before the credentials are cloned; a shared filter lends nothing.
    pub fn with_cloud(mut self, cloud: Lent) -> Self {
        if cloud.family != CredentialFamilyV1::CloudCli {
            return self;
        }
        // Only before the filter is shared: a session holds one filter.
        let Some(known) = Arc::get_mut(&mut self.known) else {
            return self;
        };
        let token = cloud
            .session_token()
            .is_none_or(|token| known.register(token.as_bytes()));
        if token && known.register(cloud.secret.as_bytes()) {
            self.cloud = Some(Arc::new(cloud));
        }
        self
    }

    /// Lend to `cluster`'s API server. A token is lent only when the filter
    /// can find it; a client certificate never reaches a request. Call it
    /// before the credentials are cloned, as with `with_cloud`.
    pub fn with_cluster(mut self, cluster: crate::cluster_lend::Cluster) -> Self {
        // A host another credential is lent to keeps that credential: which
        // one a request gets must not depend on its port.
        if self.lent.contains_key(cluster.host()) {
            return self;
        }
        let Some(known) = Arc::get_mut(&mut self.known) else {
            return self;
        };
        let lent = cluster.lent();
        if !lent.has_header() || known.register(lent.secret.as_bytes()) {
            self.cluster = Some(Arc::new(cluster));
        }
        self
    }

    /// Sign in to `database` for the box. Its password is lent only when
    /// the filter can find it.
    pub fn with_database(mut self, database: crate::database_lend::Database) -> Self {
        let Some(known) = Arc::get_mut(&mut self.known) else {
            return self;
        };
        if known.register(database.lent().key_pair().1.as_bytes()) {
            self.database = Some(Arc::new(database));
        }
        self
    }

    /// Screen the box's container requests to `engine`. It holds no secret,
    /// so nothing is registered with the filter.
    pub fn with_container(mut self, engine: crate::container_lend::Engine) -> Self {
        self.container = Some(Arc::new(engine));
        self
    }

    /// The container engine lent, when there is one.
    pub fn container(&self) -> Option<&crate::container_lend::Engine> {
        self.container.as_deref()
    }

    /// The database lent to, when there is one.
    pub fn database(&self) -> Option<&crate::database_lend::Database> {
        self.database.as_deref()
    }

    /// The cluster API server lent to, when there is one.
    pub fn cluster(&self) -> Option<&crate::cluster_lend::Cluster> {
        self.cluster.as_deref()
    }

    /// Whether a cloud key pair is lent.
    pub fn lends_cloud(&self) -> bool {
        self.cloud.is_some()
    }

    /// The repositories the code-host API family may touch. The broker adds
    /// each one's node id once the code host has named it.
    pub fn with_scope(mut self, scope: Scope) -> Self {
        self.scope = Arc::new(Mutex::new(scope));
        self
    }

    pub(crate) fn scope(&self) -> &Mutex<Scope> {
        &self.scope
    }

    pub fn lends_for(&self, host: &Host) -> bool {
        self.lent(host).is_some()
    }

    pub(crate) fn lent(&self, host: &Host) -> Option<&Lent> {
        self.lent
            .get(host)
            .map(Arc::as_ref)
            .or_else(|| {
                self.cloud
                    .as_deref()
                    .filter(|_| crate::cloud_lend::api_host(host))
            })
            .or_else(|| {
                self.cluster
                    .as_deref()
                    .filter(|cluster| cluster.host() == host)
                    .map(crate::cluster_lend::Cluster::lent)
            })
    }

    pub fn hosts(&self) -> impl Iterator<Item = &Host> {
        self.lent.keys()
    }

    /// The package registries this session lends a token to, each with the
    /// path the token is configured for.
    pub fn registries(&self) -> impl Iterator<Item = (&Host, &str)> {
        self.lent
            .iter()
            .filter(|(_, lent)| lent.family == CredentialFamilyV1::PackageRegistry)
            .map(|(host, lent)| (host, lent.prefix()))
    }

    pub fn known(&self) -> &KnownSecrets {
        &self.known
    }

    /// Register one more value with this session's filter: a workspace
    /// secret the box holds as a placeholder or a lease (GSB-T192, T193).
    /// `false` when the value is too short for the filter to find, or the
    /// filter is already shared: the value must then not be delivered.
    pub fn register_known(&mut self, value: &[u8]) -> bool {
        Arc::get_mut(&mut self.known).is_some_and(|known| known.register(value))
    }

    /// Register a value the box gets as itself, not as a placeholder. Every
    /// pinned host is then read on 443 and refused on any other port, so the
    /// filter sees each request that could carry the value (GSB-T072).
    pub fn register_lease(&mut self, value: &[u8]) -> bool {
        let registered = self.register_known(value);
        self.leased |= registered;
        registered
    }

    /// Whether the box holds a leased secret value.
    pub fn holds_lease(&self) -> bool {
        self.leased
    }
}

/// What a request to a credential host is, by the family's rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// The family lends its credential to this request.
    Lend,
    /// A held effect: refused in the box until the outbox carries it.
    Held,
    /// Neither: the request goes on as the box sent it, with no credential.
    Pass,
}

/// The git smart-HTTP rule. Fetch is `GET …/info/refs?service=git-upload-pack`
/// and `POST …/git-upload-pack`; push is the same pair for
/// `git-receive-pack`. The target is the origin form the box sent.
pub fn git_use(method: &str, target: &str) -> Use {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let service = |name: &str| match method {
        "GET" => path.ends_with("/info/refs") && query == format!("service={name}"),
        "POST" => path.ends_with(&format!("/{name}")) && query.is_empty(),
        _ => false,
    };
    // A receive-pack anywhere in the target is a push, whatever the method.
    if service("git-receive-pack") || target.contains("git-receive-pack") {
        return Use::Held;
    }
    if service("git-upload-pack") && !path.contains("/../") && !path.contains("//") {
        return Use::Lend;
    }
    Use::Pass
}

/// A repository path as the broker compares it: rooted, with no trailing
/// slash and no `.git` suffix. A path that climbs, doubles a slash or holds
/// a control byte names no repository.
fn repository_key(path: &str) -> Option<String> {
    let path = path.trim_end_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let rooted = path.starts_with('/') && path.len() > 1;
    let clean = !path.contains("//")
        && !path.split('/').any(|part| part == "..")
        && !path.bytes().any(|byte| byte.is_ascii_control());
    (rooted && clean).then(|| path.to_owned())
}

/// The rule for `lent`'s family on the request head alone, or `None` for a
/// family that decides only once it has read the body (`code_host_lend.rs`).
pub fn family_use(lent: &Lent, method: &str, target: &str) -> Option<Use> {
    match lent.family {
        CredentialFamilyV1::GitHttps => Some(git_use(method, target)),
        CredentialFamilyV1::CodeHostApi
        | CredentialFamilyV1::CloudCli
        | CredentialFamilyV1::ClusterApi
        | CredentialFamilyV1::RemoteDatabase
        | CredentialFamilyV1::ContainerEngine => None,
        CredentialFamilyV1::PackageRegistry => Some(crate::registry_lend::registry_use(
            method,
            target,
            lent.prefix(),
        )),
    }
}

#[cfg(test)]
#[path = "credential_tests.rs"]
mod tests;
