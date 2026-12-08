use std::cell::RefCell;

use guard_command::egress_caller::EgressProxy;
use guard_provider_integrations::client::{ProviderLimits, ProviderMethod, ProviderRequest};
use zeroize::Zeroizing;

use super::*;

const FIXTURE_ID: &str = "provider.fixture-shield";
const PINNED_ID: &str = "provider.exampleshield";

/// Records every URL a transport asks to reach and refuses it, so no test opens a socket.
#[derive(Default)]
struct RecordingPolicy(RefCell<Vec<String>>);

impl EgressPolicy for RecordingPolicy {
    fn validate(&self, url: &str) -> Result<(), String> {
        self.0.borrow_mut().push(url.to_owned());
        Err("refused in tests".to_owned())
    }

    fn proxy(&self, _url: &str) -> EgressProxy {
        EgressProxy::Direct
    }
}

fn origin() -> FixtureOrigin {
    FixtureOrigin::parse("http://127.0.0.1:8123").unwrap()
}

fn fixture() -> CompiledProviderIntegrationV1 {
    compile_provider_integration(FIXTURE_MANIFEST.as_bytes(), &[]).unwrap()
}

fn pinned() -> CompiledProviderIntegrationV1 {
    let mut provider = fixture();
    provider.id = PINNED_ID.to_owned();
    provider
}

fn request(host: &str) -> ProviderRequest {
    ProviderRequest {
        method: ProviderMethod::Post,
        host: host.to_owned(),
        path: "/v1/guard/origin".to_owned(),
        query: None,
        header: "x-provider-key".to_owned(),
        key: Zeroizing::new("kept-in-the-resident".to_owned()),
        body: Some(r#"{"origin":"https://storefront.example.com"}"#.to_owned()),
    }
}

const LIMITS: ProviderLimits = ProviderLimits {
    timeout_ms: 500,
    max_response_bytes: 1024,
};

/// The URLs one send through `provider`'s route asked for, or `None` when it had no route.
fn reached(
    provider: &CompiledProviderIntegrationV1,
    origin: Option<FixtureOrigin>,
) -> Option<Vec<String>> {
    let policy = RecordingPolicy::default();
    let host = provider.hosts[0].clone();
    let mut send = |transport: &dyn ProviderTransport| {
        assert!(transport.send(&request(&host), LIMITS).is_err());
    };
    with_route_transport(provider, &policy, origin, &mut send)?;
    Some(policy.0.into_inner())
}

#[test]
fn the_fixture_manifest_compiles_under_the_reserved_prefix() {
    let compiled = fixture();
    assert_eq!(compiled.id, FIXTURE_ID);
    assert!(is_fixture_provider(&compiled.id));
    assert_eq!(
        compiled.hosts,
        vec!["api.fixture-shield.example".to_owned()]
    );
}

#[test]
fn without_a_fixture_origin_the_served_set_is_the_shipped_set() {
    assert!(served_with(&[], None).is_empty());
    let shipped = [pinned()];
    let served = served_with(&shipped, None);
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].id, PINNED_ID);
}

fn verified_fixture() -> CompiledProviderIntegrationV1 {
    let verified = [VERIFIED_FIXTURE_ID];
    compile_provider_integration(VERIFIED_FIXTURE_MANIFEST.as_bytes(), &verified).unwrap()
}

fn ids(served: &[CompiledProviderIntegrationV1]) -> Vec<&str> {
    served.iter().map(|provider| provider.id.as_str()).collect()
}

#[test]
fn a_fixture_origin_adds_each_fixture_provider_once() {
    let served = served_with(&[pinned()], Some(origin()));
    let expected = vec![PINNED_ID, FIXTURE_ID, VERIFIED_FIXTURE_ID];
    assert_eq!(ids(&served), expected);
    // A shipped provider with a fixture id keeps its place and is not doubled.
    let served = served_with(&[fixture()], Some(origin()));
    assert_eq!(ids(&served), vec![FIXTURE_ID, VERIFIED_FIXTURE_ID]);
}

#[test]
fn only_the_sentinel_fixture_is_verified() {
    let served = served_with(&[], Some(origin()));
    let verified: Vec<(&str, bool)> = served
        .iter()
        .map(|provider| (provider.id.as_str(), provider.verified))
        .collect();
    let expected = vec![(FIXTURE_ID, false), (VERIFIED_FIXTURE_ID, true)];
    assert_eq!(verified, expected);
    // The claim needs the id on the verified list, as a contributed manifest does.
    let unlisted = compile_provider_integration(VERIFIED_FIXTURE_MANIFEST.as_bytes(), &[]);
    assert!(!matches!(unlisted, Ok(provider) if provider.verified));
}

#[test]
fn the_verified_fixture_looks_up_on_its_own_path() {
    let compiled = verified_fixture();
    assert!(is_fixture_provider(&compiled.id));
    let paths: Vec<&str> = compiled
        .capabilities
        .iter()
        .map(|capability| capability.request.path.as_str())
        .collect();
    assert_eq!(paths, vec!["/v1/guard/sentinel/origin"]);
    let urls = reached(&compiled, Some(origin())).unwrap();
    assert!(!urls.is_empty());
    assert!(
        urls.iter()
            .all(|url| url.starts_with("http://127.0.0.1:8123/")),
        "{urls:?}"
    );
    assert!(reached(&compiled, None).is_none());
}

#[test]
fn this_test_process_serves_no_provider() {
    assert!(fixture_origin().is_none());
    assert!(served_providers().is_empty());
}

#[test]
fn a_pinned_provider_keeps_its_https_route_with_a_fixture_origin() {
    for origin in [None, Some(origin())] {
        let urls = reached(&pinned(), origin).expect("pinned route");
        assert!(
            urls.iter()
                .all(|url| url.starts_with("https://api.fixture-shield.example/")),
            "{urls:?}"
        );
    }
}

#[test]
fn the_fixture_provider_reaches_only_the_loopback_origin() {
    let urls = reached(&fixture(), Some(origin())).unwrap();
    assert!(!urls.is_empty());
    assert!(
        urls.iter()
            .all(|url| url.starts_with("http://127.0.0.1:8123/v1/guard/origin")),
        "{urls:?}"
    );
}

#[test]
fn the_fixture_provider_has_no_route_without_an_origin() {
    let mut called = false;
    let policy = RecordingPolicy::default();
    let mut send = |_: &dyn ProviderTransport| called = true;
    let answer = with_route_transport(&fixture(), &policy, None, &mut send);
    assert!(answer.is_none());
    assert!(!called);
    assert!(policy.0.into_inner().is_empty());
}
