use super::*;
use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{ServerName, UnixTime};
use rustls::RootCertStore;

fn verifier_for(authority: &Authority) -> Arc<WebPkiServerVerifier> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(authority.certificate_der().to_vec()))
        .unwrap();
    WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .unwrap()
}

fn verifies(authority: &Authority, leaf: &Leaf, name: &str) -> bool {
    verifier_for(authority)
        .verify_server_cert(
            &leaf.chain[0],
            &leaf.chain[1..],
            &ServerName::try_from(name.to_owned()).unwrap(),
            &[],
            UnixTime::now(),
        )
        .is_ok()
}

fn host(name: &str) -> Host {
    Host::Name(name.into())
}

#[test]
fn a_leaf_chains_to_the_authority_for_its_host_only() {
    let authority = Authority::generate().unwrap();
    let leaf = authority.leaf(&host("unknown.example.test")).unwrap();
    assert!(verifies(&authority, &leaf, "unknown.example.test"));
    assert!(!verifies(&authority, &leaf, "other.example.test"));
}

#[test]
fn a_reloaded_authority_issues_leaves_that_chain_to_the_stored_certificate() {
    let original = Authority::generate().unwrap();
    let reloaded = Authority::load(original.certificate_der(), &original.key_der()).unwrap();
    let leaf = reloaded.leaf(&host("docs.example.test")).unwrap();
    assert!(verifies(&original, &leaf, "docs.example.test"));
}

#[test]
fn another_authority_does_not_verify_the_leaf() {
    let first = Authority::generate().unwrap();
    let second = Authority::generate().unwrap();
    let leaf = first.leaf(&host("docs.example.test")).unwrap();
    assert!(!verifies(&second, &leaf, "docs.example.test"));
}

#[test]
fn leaves_are_cached_per_host() {
    let authority = Authority::generate().unwrap();
    let first = authority.leaf(&host("a.example.test")).unwrap();
    let again = authority.leaf(&host("a.example.test")).unwrap();
    assert!(Arc::ptr_eq(&first, &again));
}

#[test]
fn a_cached_leaf_is_replaced_before_it_expires() {
    let authority = Authority::generate().unwrap();
    let first = authority.leaf(&host("a.example.test")).unwrap();
    let soon = OffsetDateTime::now_utc() + Duration::days(5);
    let still = authority.leaf_at(&host("a.example.test"), soon).unwrap();
    assert!(Arc::ptr_eq(&first, &still));
    let late = OffsetDateTime::now_utc() + Duration::days(6) + Duration::hours(1);
    let renewed = authority.leaf_at(&host("a.example.test"), late).unwrap();
    assert!(!Arc::ptr_eq(&first, &renewed));
    assert!(verifies(&authority, &renewed, "a.example.test"));
}

#[test]
fn a_damaged_or_mismatched_certificate_does_not_load() {
    let authority = Authority::generate().unwrap();
    let certificate = authority.certificate_der();
    let truncated = &certificate[..certificate.len() / 2];
    assert_eq!(
        Authority::load(truncated, &authority.key_der()).err(),
        Some(AuthorityError::Load)
    );
    let other = Authority::generate().unwrap();
    assert_eq!(
        Authority::load(other.certificate_der(), &authority.key_der()).err(),
        Some(AuthorityError::Load)
    );
}

#[test]
fn an_authority_outside_its_window_does_not_load() {
    // Expired, too near its end to cover a leaf, and not yet valid.
    for age in [Duration::days(800), Duration::days(727), -Duration::days(2)] {
        let key = KeyPair::generate().unwrap();
        let certificate = authority_params(OffsetDateTime::now_utc() - age)
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert_eq!(
            Authority::load(certificate.der(), &key.serialize_der()).err(),
            Some(AuthorityError::Load)
        );
    }
    let fresh = Authority::generate().unwrap();
    let (not_before, not_after) =
        crate::authority_validity::validity(fresh.certificate_der()).unwrap();
    assert!(
        not_before < OffsetDateTime::now_utc() && not_after - not_before == Duration::days(730)
    );
}

#[test]
fn addresses_get_no_leaf() {
    let authority = Authority::generate().unwrap();
    let address = Host::Address("198.51.100.7".parse().unwrap());
    assert!(authority.leaf(&address).is_err());
}

#[test]
fn a_bad_key_does_not_load() {
    let authority = Authority::generate().unwrap();
    assert_eq!(
        Authority::load(authority.certificate_der(), b"not a key").err(),
        Some(AuthorityError::Load)
    );
}

#[test]
fn pem_wraps_at_sixty_four_columns() {
    let text = pem("CERTIFICATE", &[0u8; 100]);
    assert!(text.starts_with("-----BEGIN CERTIFICATE-----\n"));
    assert!(text.ends_with("-----END CERTIFICATE-----\n"));
    assert!(text.lines().all(|line| line.len() <= 64));
}
