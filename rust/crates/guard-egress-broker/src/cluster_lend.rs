//! The cluster API rule (GSB-T221).
//!
//! The box's cluster client holds a placeholder token and reaches the API
//! server through the broker, which terminates its TLS with the box
//! authority. The broker reads each request and lends the person's token,
//! or presents their client certificate, only to a read: a `GET` or `HEAD`
//! of the API's own paths, watches included. A read of secrets, an exec,
//! attach, port-forward or proxy call, a connection upgrade, an
//! impersonation header, and every write is a held effect. The broker
//! reaches the server over its own TLS, verified against the cluster's
//! authority alone, never the public roots.

use std::sync::Arc;

use guard_contracts::CredentialFamilyV1;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroizing;

use crate::credential::{Lent, Use};
use crate::host::Host;
use crate::request::Head;

/// The API's own path roots. Anything else on the server is held.
const API_ROOTS: &[&str] = &[
    "/api", "/apis", "/version", "/openapi", "/healthz", "/livez", "/readyz",
];
/// Path parts that run something in a workload or open a channel to one.
const CHANNELS: &[&str] = &["exec", "attach", "portforward", "proxy"];
/// The resource whose read returns a secret.
const SECRETS: &str = "secrets";
/// Headers that ask the server to act as someone else.
const IMPERSONATE: &str = "impersonate-";

/// How the person's configuration authenticates to the cluster.
pub enum ClusterAuthentication {
    /// A static token, sent as `Authorization: Bearer`.
    Token(String),
    /// A client certificate chain and its private key, both PEM, presented
    /// on the broker's own TLS connection.
    Certificate {
        chain_pem: Zeroizing<Vec<u8>>,
        key_pem: Zeroizing<Vec<u8>>,
    },
}

/// One cluster's API server and what the broker lends it.
pub struct Cluster {
    host: Host,
    port: u16,
    /// The token, as a `ClusterApi` credential; for a client certificate,
    /// a credential with no header of its own.
    lent: Lent,
    /// TLS toward the server: its own authority, and the client
    /// certificate when that is the credential.
    upstream: Arc<rustls::ClientConfig>,
    /// The namespace the same configuration's context selects, so the box
    /// never pairs this server with a namespace another context named.
    namespace: Option<String>,
}

impl std::fmt::Debug for Cluster {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Cluster")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Cluster {
    /// `None` when the server is not a host name off this machine, the
    /// authority holds no certificate or one that does not parse, or the
    /// credential is unusable.
    pub fn new(
        host: &str,
        port: u16,
        authority_pem: &[u8],
        authentication: ClusterAuthentication,
    ) -> Option<Self> {
        let host = Host::parse(host)?;
        if !matches!(host, Host::Name(_)) || host.is_local() || port == 0 {
            return None;
        }
        let mut roots = rustls::RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(authority_pem) {
            roots.add(certificate.ok()?).ok()?;
        }
        if roots.is_empty() {
            return None;
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots);
        let (mut config, lent) = match authentication {
            ClusterAuthentication::Token(token) => (
                builder.with_no_client_auth(),
                Lent::token(CredentialFamilyV1::ClusterApi, token)?,
            ),
            ClusterAuthentication::Certificate { chain_pem, key_pem } => {
                let chain = CertificateDer::pem_slice_iter(&chain_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .ok()?;
                let key = PrivateKeyDer::from_pem_slice(&key_pem).ok()?;
                if chain.is_empty() {
                    return None;
                }
                (
                    builder.with_client_auth_cert(chain, key).ok()?,
                    Lent::presented(CredentialFamilyV1::ClusterApi),
                )
            }
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Some(Cluster {
            host,
            port,
            lent,
            upstream: Arc::new(config),
            namespace: None,
        })
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    /// Records the namespace read from the configuration this cluster came
    /// from.
    pub fn with_namespace(mut self, namespace: Option<String>) -> Self {
        self.namespace = namespace;
        self
    }

    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn lent(&self) -> &Lent {
        &self.lent
    }

    pub(crate) fn upstream(&self) -> Arc<rustls::ClientConfig> {
        Arc::clone(&self.upstream)
    }
}

/// The rule for one request to the API server.
pub(crate) fn verdict(head: &Head, body: &[u8]) -> Use {
    let read = head.method == "GET" || head.method == "HEAD";
    let path = head
        .target
        .split_once('?')
        .map_or(head.target.as_str(), |(path, _)| path);
    let rooted = API_ROOTS.iter().any(|root| {
        path.strip_prefix(root)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
    // The server decodes the path before it routes it, so an escape could
    // spell a held part; a path with one is held whatever it spells.
    let plain = !path.contains("//")
        && path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !b"%\\#".contains(&byte));
    let held_part = path.split('/').any(|part| part == "." || part == "..") || holds(path);
    let upgrade = head.values("upgrade").next().is_some()
        || head
            .values("connection")
            .any(|value| value.to_ascii_lowercase().contains("upgrade"));
    let impersonates = head
        .headers
        .iter()
        .any(|(name, _)| name.to_ascii_lowercase().starts_with(IMPERSONATE));
    if read && rooted && plain && !held_part && !upgrade && !impersonates && body.is_empty() {
        Use::Lend
    } else {
        Use::Held
    }
}

/// Whether a resource path reads secrets or opens a channel. Only the
/// resource and subresource positions count, so an object that happens to
/// be named like one is read like any other.
fn holds(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    // `/api/<version>/...` and `/apis/<group>/<version>/...`.
    let start = match parts.first() {
        Some(&"api") => 2,
        Some(&"apis") => 3,
        _ => return false,
    };
    let mut rest = parts.get(start..).unwrap_or_default();
    if rest.first() == Some(&"watch") {
        rest = &rest[1..];
    }
    let resource = if rest.first() == Some(&"namespaces") && rest.len() > 2 {
        2
    } else {
        0
    };
    let Some(kind) = rest.get(resource) else {
        return false;
    };
    *kind == SECRETS
        || CHANNELS.contains(kind)
        || rest
            .get(resource + 2..)
            .unwrap_or_default()
            .iter()
            .any(|part| CHANNELS.contains(part))
}

#[cfg(test)]
#[path = "cluster_lend_tests.rs"]
mod tests;
