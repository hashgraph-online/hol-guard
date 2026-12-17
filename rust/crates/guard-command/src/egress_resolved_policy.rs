//! Resolve destination rules, proxy credentials and trusted certificates.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{canonical_hostname, proxy_map, ManagedNetworkPolicy};
use crate::egress_caller::{EgressPolicy, EgressProxy, EgressProxyCredentials, EgressTrust};
use crate::egress_proxy_credentials::load_proxy_credentials;
use crate::restricted_archive_transport::PUBLIC_REGISTRIES;

/// `export_managed_trust_roots` bounds the export at 1024 roots.
const MAX_TRUST_ROOTS: usize = 1024;
/// Those roots bounded at 16 KiB each, with PEM armour over the DER.
const MAX_TRUST_BUNDLE_BYTES: usize = MAX_TRUST_ROOTS * 24 * 1024;

/// The destination and proxy rules of a resolved managed network policy.
pub struct ManagedEgressPolicy {
    allow_public_registries: bool,
    proxies: BTreeMap<String, String>,
    credentials: BTreeMap<String, EgressProxyCredentials>,
    trust: EgressTrust,
}

impl ManagedEgressPolicy {
    /// `Err(code)` is a policy that cannot be honoured — a mode/URL mismatch,
    /// an unusable proxy, a malformed credential record or a managed CA with
    /// no exported trust roots — which must fail the evaluation closed rather
    /// than fall back to a direct connection or to default trust.
    pub fn resolve(policy: &ManagedNetworkPolicy) -> Result<Self, &'static str> {
        Self::with_trust(policy, managed_trust(policy)?)
    }

    /// Resolve a machine policy with its verified administrator and platform
    /// bundles. The caller authenticates both files before supplying bytes.
    pub fn resolve_with_machine_roots(
        policy: &ManagedNetworkPolicy,
        platform: &[u8],
        administrator: &[u8],
    ) -> Result<Self, &'static str> {
        const INVALID: &str = "managed_trust_roots_invalid";
        if policy.ca_bundle_path.is_none() || policy.trust_roots_path.is_some() {
            return Err(INVALID);
        }
        let mut roots = Vec::new();
        let mut store = rustls::RootCertStore::empty();
        for bundle in [platform, administrator] {
            if bundle.len() > MAX_TRUST_BUNDLE_BYTES {
                return Err(INVALID);
            }
            let before = roots.len();
            for item in ureq::tls::parse_pem(bundle) {
                let Ok(ureq::tls::PemItem::Certificate(cert)) = item else {
                    return Err(INVALID);
                };
                if roots.len() >= MAX_TRUST_ROOTS || cert.der().len() > 16 * 1024 {
                    return Err(INVALID);
                }
                store.add(cert.der().into()).map_err(|_| INVALID)?;
                roots.push(cert);
            }
            if roots.len() == before {
                return Err(INVALID);
            }
        }
        Self::with_trust(policy, EgressTrust::Roots(Arc::new(roots)))
    }

    fn with_trust(policy: &ManagedNetworkPolicy, trust: EgressTrust) -> Result<Self, &'static str> {
        let proxies = proxy_map(policy)?;
        let mut credentials = BTreeMap::new();
        for proxy in proxies.values() {
            if credentials.contains_key(proxy) {
                continue;
            }
            if let Some(found) = load_proxy_credentials(proxy)? {
                credentials.insert(proxy.clone(), found);
            }
        }
        Ok(Self {
            allow_public_registries: policy.allow_public_registries,
            proxies,
            credentials,
            trust,
        })
    }

    /// The resolved proxy per scheme, for a caller that reports it.
    pub fn proxies(&self) -> &BTreeMap<String, String> {
        &self.proxies
    }
}

/// The trust anchors a resolved policy verifies every exchange against.
fn managed_trust(policy: &ManagedNetworkPolicy) -> Result<EgressTrust, &'static str> {
    let Some(path) = policy.trust_roots_path.as_ref() else {
        // Honouring the administrator's CA on its own would mean verifying
        // against that CA alone, so an unexported managed CA fails closed
        // instead of exchanging under narrower - or wider - trust than the
        // policy describes.
        return match policy.ca_bundle_path {
            Some(_) => Err("managed_trust_roots_required"),
            None => Ok(EgressTrust::Default),
        };
    };
    let bundle = std::fs::read(path).map_err(|_| "managed_trust_roots_invalid")?;
    if bundle.len() > MAX_TRUST_BUNDLE_BYTES {
        return Err("managed_trust_roots_invalid");
    }
    let mut roots = Vec::new();
    for item in ureq::tls::parse_pem(&bundle) {
        match item {
            Ok(ureq::tls::PemItem::Certificate(certificate)) => roots.push(certificate),
            // A key or anything else in the bundle is not an anchor; the
            // export writes certificates alone.
            Ok(_) => continue,
            Err(_) => return Err("managed_trust_roots_invalid"),
        }
        if roots.len() > MAX_TRUST_ROOTS {
            return Err("managed_trust_roots_invalid");
        }
    }
    if roots.is_empty() {
        return Err("managed_trust_roots_invalid");
    }
    Ok(EgressTrust::Roots(Arc::new(roots)))
}

impl EgressPolicy for ManagedEgressPolicy {
    fn validate(&self, url: &str) -> Result<(), String> {
        let Some(hostname) = canonical_hostname(url) else {
            return Err("managed_destination_invalid".to_owned());
        };
        if !self.allow_public_registries && PUBLIC_REGISTRIES.contains(&hostname.as_str()) {
            return Err("managed_public_registry_disabled".to_owned());
        }
        Ok(())
    }

    fn proxy(&self, url: &str) -> EgressProxy {
        let scheme = url
            .split_once("://")
            .map(|(scheme, _)| scheme.to_ascii_lowercase())
            .unwrap_or_default();
        // A managed policy that selects no proxy is a direct connection, not
        // an invitation to read the environment: `session.trust_env` is false
        // whenever a managed policy applies.
        match self.proxies.get(&scheme) {
            Some(proxy) => EgressProxy::Url {
                url: proxy.clone(),
                credentials: self.credentials.get(proxy).cloned(),
            },
            None => EgressProxy::Direct,
        }
    }

    fn trust(&self) -> EgressTrust {
        self.trust.clone()
    }
}
