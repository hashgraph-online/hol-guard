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
            },
        )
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
    known: Arc<KnownSecrets>,
    scope: Arc<Mutex<Scope>>,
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
            known: Arc::new(known),
            scope: Arc::default(),
        }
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
        self.lent.contains_key(host)
    }

    pub(crate) fn lent(&self, host: &Host) -> Option<&Lent> {
        self.lent.get(host).map(Arc::as_ref)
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
        CredentialFamilyV1::CodeHostApi => None,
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
