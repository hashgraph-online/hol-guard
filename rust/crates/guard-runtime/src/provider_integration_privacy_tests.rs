//! Privacy suite (BP-T151).
//!
//! For every capability, the serialized request carries exactly the declared share set: each
//! declared field holds its fact, and no other fact the action carries leaves the device. An origin
//! or site group that may never be shared produces no request at all.

use guard_command::provider_integration_compile::compile_provider_integration;

use super::*;

const EXAMPLESHIELD: &[u8] =
    include_bytes!("../../../../tests/fixtures/provider_integrations/exampleshield/manifest.json");

fn all_facts() -> BTreeMap<Fact, Value> {
    BTreeMap::from([
        (Fact::TargetOrigin, json!("https://shop.example.com")),
        (Fact::TargetSiteGroup, json!("example.com")),
        (Fact::TargetPathPrefix, json!("/checkout")),
        (Fact::ActionVerb, json!("submit")),
        (Fact::ActionIntent, json!("purchase")),
        (Fact::PageScriptHashes, json!([digest(3), digest(4)])),
        (Fact::DownloadSha256, json!(digest(5))),
        (Fact::GuardVersion, json!("3.61.0")),
        (Fact::AskedLine, json!("Buy the blue shoes")),
    ])
}

fn declaring(capability: Cap, body: Vec<(&str, Fact)>) -> CompiledProviderIntegrationV1 {
    let mut manifest = manifest(body);
    manifest.capabilities[0].capability = capability;
    manifest
}

fn opted_in_rig() -> Rig {
    rig_with(vec![Fact::TargetPathPrefix, Fact::AskedLine], true)
}

fn run(
    rig: &mut Rig,
    transport: &FakeProvider,
    manifest: &CompiledProviderIntegrationV1,
    capability: Cap,
    facts: &BTreeMap<Fact, Value>,
) -> LookupReport {
    let job = LookupJob {
        manifest,
        manifest_digest: &digest(7),
        capability,
        subject: subject(),
        facts,
        jitter: 0,
        cache: false,
    };
    run_lookup(
        &mut rig.worker,
        &rig.connection,
        &mut rig.secrets,
        transport,
        &job,
        NOW,
    )
    .unwrap()
}

/// The one request the transport saw, parsed.
fn sent_body(transport: &FakeProvider) -> Value {
    let requests = transport.requests();
    assert_eq!(requests.len(), 1, "exactly one request");
    let body = requests[0].body.as_deref().expect("a body");
    serde_json::from_str(body).unwrap()
}

/// The body the declared fields say should go out, built from `facts`.
fn expected_body(
    capability: &CompiledProviderCapabilityV1,
    facts: &BTreeMap<Fact, Value>,
) -> Value {
    let declared: serde_json::Map<String, Value> = capability
        .request
        .body
        .iter()
        .map(|(field, fact)| (field.clone(), facts[fact].clone()))
        .collect();
    Value::Object(declared)
}

fn assert_carries_exactly_the_share_set(
    capability: &CompiledProviderCapabilityV1,
    body: &Value,
    facts: &BTreeMap<Fact, Value>,
    label: &str,
) {
    assert_eq!(*body, expected_body(capability, facts), "{label}");
    let carried: BTreeSet<Fact> = body
        .as_object()
        .unwrap()
        .keys()
        .map(|field| {
            capability
                .request
                .body
                .iter()
                .find(|(declared, _)| declared == field)
                .map(|(_, fact)| *fact)
                .unwrap_or_else(|| panic!("{label}: undeclared field {field}"))
        })
        .collect();
    assert_eq!(carried, capability.shares, "{label}");
}

#[test]
fn every_capability_sends_each_declared_fact_and_no_other() {
    let facts = all_facts();
    for capability in Cap::ALL {
        for fact in Fact::ALL {
            let label = format!("{} {}", capability.as_str(), fact_id(fact));
            let manifest = declaring(capability, vec![("value", fact)]);
            let mut rig = opted_in_rig();
            let transport = fake();
            transport.script_json(PATH, 200, r#"{"verdict":"clean"}"#);
            let report = run(&mut rig, &transport, &manifest, capability, &facts);
            if !capability.may_receive(fact) {
                assert!(
                    matches!(&report, LookupReport::NotSent(NotSent::FactRefused(refused)) if *refused == fact),
                    "{label}: {report:?}"
                );
                continue;
            }
            assert!(
                matches!(report, LookupReport::Answered { .. }),
                "{label}: {report:?}"
            );
            let body = sent_body(&transport);
            assert_eq!(body, json!({"value": facts[&fact]}), "{label}");
            assert_carries_exactly_the_share_set(&manifest.capabilities[0], &body, &facts, &label);
        }
    }
}

#[test]
fn every_capability_sends_a_full_declared_set_under_its_own_field_names() {
    let facts = all_facts();
    let fields = [
        "origin", "group", "prefix", "verb", "intent", "scripts", "download", "client", "asked",
    ];
    for capability in Cap::ALL {
        let body = fields
            .iter()
            .copied()
            .zip(Fact::ALL)
            .filter(|(_, fact)| capability.may_receive(*fact))
            .collect();
        let manifest = declaring(capability, body);
        let mut rig = opted_in_rig();
        let transport = fake();
        transport.script_json(PATH, 200, r#"{"verdict":"clean"}"#);
        let report = run(&mut rig, &transport, &manifest, capability, &facts);
        assert!(
            matches!(report, LookupReport::Answered { .. }),
            "{}: {report:?}",
            capability.as_str()
        );
        assert_carries_exactly_the_share_set(
            &manifest.capabilities[0],
            &sent_body(&transport),
            &facts,
            capability.as_str(),
        );
    }
}

#[test]
fn an_opt_in_fact_the_user_left_off_sends_nothing_for_any_capability() {
    let facts = all_facts();
    for capability in Cap::ALL {
        let manifest = declaring(
            capability,
            vec![
                ("origin", Fact::TargetOrigin),
                ("prefix", Fact::TargetPathPrefix),
            ],
        );
        let mut rig = connected_rig();
        let transport = fake();
        transport.script_json(PATH, 200, r#"{"verdict":"clean"}"#);
        let report = run(&mut rig, &transport, &manifest, capability, &facts);
        assert_eq!(
            report,
            LookupReport::NotSent(NotSent::FactRefused(Fact::TargetPathPrefix)),
            "{}",
            capability.as_str()
        );
        assert!(transport.requests().is_empty(), "{}", capability.as_str());
    }
}

/// Origins that may never leave the device: loopback, private and link-local addresses, every IP
/// spelling, single-label hosts, each reserved or local-only suffix, and anything that is more
/// than a scheme, a host and a port.
fn excluded_origins() -> Vec<String> {
    let mut origins: Vec<String> = [
        "http://localhost:3000",
        "http://127.0.0.1",
        "http://127.1",
        "http://2130706433",
        "http://0x7f.0.0.1",
        "https://[::1]",
        "https://[fd00::1]",
        "https://10.0.0.8",
        "https://172.16.4.2",
        "https://192.168.1.20",
        "https://169.254.169.254",
        "https://intranet",
        "https://shop.example.com/checkout",
        "https://shop.example.com/?q=1",
        "https://shop.example.com#top",
        "https://user@shop.example.com",
        "https://shop.example.com:0",
        "ftp://shop.example.com",
        "file:///etc/hosts",
        "shop.example.com",
        "",
    ]
    .iter()
    .map(|origin| (*origin).to_owned())
    .collect();
    for suffix in [
        "local",
        "internal",
        "test",
        "localhost",
        "localdomain",
        "lan",
        "home",
        "home.arpa",
        "corp",
        "intranet",
        "private",
        "example",
        "invalid",
        "onion",
        "arpa",
    ] {
        origins.push(format!("https://{suffix}"));
        origins.push(format!("https://app.{suffix}"));
        origins.push(format!("https://APP.{}", suffix.to_ascii_uppercase()));
    }
    origins
}

/// The bare hosts of the excluded `http` and `https` origins, which are just as private as a site
/// group.
fn excluded_site_groups() -> Vec<String> {
    excluded_origins()
        .into_iter()
        .filter_map(|origin| {
            let host = origin
                .strip_prefix("https://")
                .or_else(|| origin.strip_prefix("http://"))?;
            (!host.is_empty() && !host.contains(['/', '?', '#', '@', ':', '[']))
                .then(|| host.to_owned())
        })
        .collect()
}

fn assert_never_sent(fact: Fact, values: Vec<String>) {
    for capability in Cap::ALL {
        let manifest = declaring(capability, vec![("subject", fact)]);
        for value in &values {
            let mut facts = all_facts();
            facts.insert(fact, json!(value));
            let mut rig = opted_in_rig();
            let transport = fake();
            transport.script_json(PATH, 200, r#"{"verdict":"clean"}"#);
            let report = run(&mut rig, &transport, &manifest, capability, &facts);
            let label = format!("{} {value:?}", capability.as_str());
            assert_eq!(
                report,
                LookupReport::NotSent(NotSent::FactRefused(fact)),
                "{label}"
            );
            assert!(transport.requests().is_empty(), "{label}");
        }
    }
}

#[test]
fn an_excluded_origin_produces_no_request_for_any_capability() {
    assert_never_sent(Fact::TargetOrigin, excluded_origins());
}

#[test]
fn an_excluded_site_group_produces_no_request_for_any_capability() {
    let groups = excluded_site_groups();
    assert!(groups.len() > 40, "the host list was built");
    assert_never_sent(Fact::TargetSiteGroup, groups);
}

#[test]
fn the_fixture_manifest_sends_exactly_what_it_declares() {
    let manifest = compile_provider_integration(EXAMPLESHIELD, &[]).unwrap();
    let host = manifest.hosts[0].clone();
    let facts = all_facts();
    assert!(!manifest.capabilities.is_empty());
    for capability in &manifest.capabilities {
        let mut rig = connected_rig();
        let transport = FakeProvider::new(&[host.as_str()], KEY);
        transport.script_json(&capability.request.path, 200, r#"{"verdict":"clean"}"#);
        let id = capability.capability;
        let report = run(&mut rig, &transport, &manifest, id, &facts);
        let label = id.as_str();
        assert!(
            matches!(report, LookupReport::Answered { .. }),
            "{label}: {report:?}"
        );
        assert_eq!(
            transport.requests()[0].url,
            format!("https://{host}{}", capability.request.path),
            "{label}"
        );
        assert_carries_exactly_the_share_set(capability, &sent_body(&transport), &facts, label);
    }
}
