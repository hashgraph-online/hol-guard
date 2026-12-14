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

pub struct Authority {
    params: CertificateParams,
    key: KeyPair,
    certificate: CertificateDer<'static>,
    leaves: Mutex<HashMap<Host, Arc<Leaf>>>,
}

pub struct Leaf {
    pub chain: Vec<CertificateDer<'static>>,
    key: Zeroizing<Vec<u8>>,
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
    pub fn load(certificate: &[u8], key: &[u8]) -> Result<Self, AuthorityError> {
        let key = KeyPair::try_from(key).map_err(|_| AuthorityError::Load)?;
        let params = authority_params(OffsetDateTime::now_utc())?;
        Ok(Authority {
            params,
            key,
            certificate: CertificateDer::from(certificate.to_vec()),
            leaves: Mutex::new(HashMap::new()),
        })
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

    /// A leaf for one host, issued on first use and cached.
    pub fn leaf(&self, host: &Host) -> Result<Arc<Leaf>, AuthorityError> {
        let mut leaves = self.leaves.lock().map_err(|_| AuthorityError::Issue)?;
        if let Some(leaf) = leaves.get(host) {
            return Ok(leaf.clone());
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
        params.not_after = now + Duration::days(7);
        let certificate = params
            .signed_by(&key, &issuer, &self.key)
            .map_err(|_| AuthorityError::Issue)?;
        Ok(Leaf {
            chain: vec![certificate.der().clone(), self.certificate.clone()],
            key: Zeroizing::new(key.serialize_der()),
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
