//! The box-local certificate authority (GSB-T071).
//!
//! Generated once per install. The private key stays with the resident; the
//! certificate is trusted only through a box's environment (the bundle the
//! box's TLS clients are pointed at) and is never added to the host trust
//! store. The broker issues a leaf for a host only when it terminates TLS for
//! that host: a credential host, or an unknown host under the web-read rule.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::host::Host;

const AUTHORITY_NAME: &str = "HOL Guard box authority";
/// Leaves issued in one broker lifetime. Past this the cache starts over.
const MAX_LEAVES: usize = 512;
/// How long a leaf is valid.
const LEAF_LIFETIME: Duration = Duration::days(7);
/// How long before a cached leaf expires the cache replaces it, so a resident
/// that runs for weeks never hands out an expired leaf.
const LEAF_RENEWAL: Duration = Duration::days(1);

pub struct Authority {
    params: CertificateParams,
    key: KeyPair,
    certificate: CertificateDer<'static>,
    leaves: Mutex<HashMap<Host, Arc<Leaf>>>,
}

pub struct Leaf {
    pub chain: Vec<CertificateDer<'static>>,
    key: Zeroizing<Vec<u8>>,
    /// When the cache stops handing this leaf out and issues a new one.
    renew_after: OffsetDateTime,
}

impl Leaf {
    pub fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.to_vec()))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthorityError {
    Generate,
    Load,
    Issue,
    /// The stored authority could not be read or written safely.
    Custody,
}

fn authority_params(not_before: OffsetDateTime) -> Result<CertificateParams, AuthorityError> {
    let mut params =
        CertificateParams::new(Vec::<String>::new()).map_err(|_| AuthorityError::Generate)?;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, AUTHORITY_NAME);
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = not_before;
    params.not_after = not_before + Duration::days(730);
    Ok(params)
}

impl Authority {
    /// A new authority with a fresh key.
    pub fn generate() -> Result<Self, AuthorityError> {
        let key = KeyPair::generate().map_err(|_| AuthorityError::Generate)?;
        let params = authority_params(OffsetDateTime::now_utc() - Duration::hours(1))?;
        let certificate = params
            .clone()
            .self_signed(&key)
            .map_err(|_| AuthorityError::Generate)?
            .der()
            .clone();
        Ok(Authority {
            params,
            key,
            certificate,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// Load a stored authority: its certificate and PKCS#8 key, both DER.
    /// Leaves name the authority by subject and key identifier, which come
    /// from the fixed name and the key, so they chain to the stored
    /// certificate.
    ///
    /// The pair is checked before it is used: a leaf issued with the key must
    /// verify against the certificate. A truncated certificate, or one made
    /// for another key, fails to load, so custody replaces it. So does one
    /// outside its validity window, or too near its end to cover a leaf's
    /// lifetime: a client trusts it as an anchor and checks no expiry.
    pub fn load(certificate: &[u8], key: &[u8]) -> Result<Self, AuthorityError> {
        let now = OffsetDateTime::now_utc();
        match crate::authority_validity::validity(certificate) {
            Some((not_before, not_after))
                if not_before <= now && now + LEAF_LIFETIME < not_after => {}
            _ => return Err(AuthorityError::Load),
        }
        let key = KeyPair::try_from(key).map_err(|_| AuthorityError::Load)?;
        let params = authority_params(OffsetDateTime::now_utc())?;
        let authority = Authority {
            params,
            key,
            certificate: CertificateDer::from(certificate.to_vec()),
            leaves: Mutex::new(HashMap::new()),
        };
        if !authority.signs_for_its_certificate() {
            return Err(AuthorityError::Load);
        }
        Ok(authority)
    }

    /// Whether a leaf this authority issues chains to its certificate.
    fn signs_for_its_certificate(&self) -> bool {
        use rustls::client::danger::ServerCertVerifier;
        const PROBE: &str = "authority-check.invalid";
        let Some(host) = Host::parse(PROBE) else {
            return false;
        };
        let Ok(leaf) = self.issue(&host) else {
            return false;
        };
        let mut roots = rustls::RootCertStore::empty();
        if roots.add(self.certificate.clone()).is_err() {
            return false;
        }
        let Ok(verifier) = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build() else {
            return false;
        };
        let Ok(name) = rustls::pki_types::ServerName::try_from(PROBE) else {
            return false;
        };
        verifier
            .verify_server_cert(
                &leaf.chain[0],
                &leaf.chain[1..],
                &name,
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .is_ok()
    }

    pub fn certificate_der(&self) -> &[u8] {
        self.certificate.as_ref()
    }

    /// The PKCS#8 key, for the resident to store. Never handed to a box.
    pub fn key_der(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.key.serialize_der())
    }

    pub fn certificate_pem(&self) -> String {
        pem("CERTIFICATE", self.certificate.as_ref())
    }

    /// A leaf for one host, issued on first use and cached until it is due
    /// for renewal.
    pub fn leaf(&self, host: &Host) -> Result<Arc<Leaf>, AuthorityError> {
        self.leaf_at(host, OffsetDateTime::now_utc())
    }

    fn leaf_at(&self, host: &Host, now: OffsetDateTime) -> Result<Arc<Leaf>, AuthorityError> {
        let mut leaves = self.leaves.lock().map_err(|_| AuthorityError::Issue)?;
        if let Some(leaf) = leaves.get(host) {
            if now < leaf.renew_after {
                return Ok(leaf.clone());
            }
        }
        let leaf = Arc::new(self.issue(host)?);
        if leaves.len() >= MAX_LEAVES {
            leaves.clear();
        }
        leaves.insert(host.clone(), leaf.clone());
        Ok(leaf)
    }

    fn issue(&self, host: &Host) -> Result<Leaf, AuthorityError> {
        let Host::Name(name) = host else {
            // Raw addresses never reach a terminated route.
            return Err(AuthorityError::Issue);
        };
        let issuer = self
            .params
            .clone()
            .self_signed(&self.key)
            .map_err(|_| AuthorityError::Issue)?;
        let key = KeyPair::generate().map_err(|_| AuthorityError::Issue)?;
        let mut params =
            CertificateParams::new(vec![name.clone()]).map_err(|_| AuthorityError::Issue)?;
        let mut subject = DistinguishedName::new();
        subject.push(DnType::CommonName, name.as_str());
        params.distinguished_name = subject;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::hours(1);
        params.not_after = now + LEAF_LIFETIME;
        let certificate = params
            .signed_by(&key, &issuer, &self.key)
            .map_err(|_| AuthorityError::Issue)?;
        Ok(Leaf {
            chain: vec![certificate.der().clone(), self.certificate.clone()],
            key: Zeroizing::new(key.serialize_der()),
            renew_after: now + LEAF_LIFETIME - LEAF_RENEWAL,
        })
    }
}

pub fn pem(label: &str, der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[cfg(test)]
#[path = "authority_tests.rs"]
mod tests;
