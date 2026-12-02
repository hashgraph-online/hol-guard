use super::{script_set, MAX_SCRIPT_HASHES};
use guard_contracts::ProviderSubjectKindV1;

fn hash(seed: usize) -> String {
    format!("{seed:064x}")
}

#[test]
fn one_set_on_one_origin_has_one_digest() {
    let first = script_set(
        "https://Docs.Example.com:443/",
        &[hash(2), hash(1).to_ascii_uppercase(), hash(2)],
    )
    .unwrap();
    let second = script_set("https://docs.example.com", &[hash(1), hash(2)]).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.origin, "https://docs.example.com");
    assert_eq!(first.hashes, [hash(1), hash(2)]);
    assert_eq!(first.subject.kind, ProviderSubjectKindV1::ScriptSet);
}

#[test]
fn another_origin_or_another_set_has_another_digest() {
    let base = script_set("https://docs.example.com", &[hash(1)]).unwrap();
    for other in [
        script_set("https://shop.example.com", &[hash(1)]).unwrap(),
        script_set("https://docs.example.com", &[hash(2)]).unwrap(),
        script_set("https://docs.example.com", &[hash(1), hash(2)]).unwrap(),
    ] {
        assert_ne!(base.subject.digest, other.subject.digest);
    }
    let origin_only =
        crate::provider_integration_routes::origin_subject("https://docs.example.com")
            .unwrap()
            .1;
    assert_ne!(base.subject.digest, origin_only.digest);
}

#[test]
fn a_set_that_may_not_be_shared_has_no_subject() {
    let full: Vec<String> = (0..MAX_SCRIPT_HASHES).map(hash).collect();
    assert!(script_set("https://docs.example.com", &full).is_some());
    let over: Vec<String> = (0..=MAX_SCRIPT_HASHES).map(hash).collect();
    for (origin, hashes) in [
        ("https://docs.example.com", Vec::new()),
        ("https://docs.example.com", over),
        ("https://docs.example.com", vec!["abc".to_owned()]),
        ("https://docs.example.com", vec!["g".repeat(64)]),
        ("http://localhost:8080", vec![hash(1)]),
        ("https://intranet.internal", vec![hash(1)]),
        ("about:blank", vec![hash(1)]),
    ] {
        assert!(script_set(origin, &hashes).is_none(), "{origin}");
    }
}
