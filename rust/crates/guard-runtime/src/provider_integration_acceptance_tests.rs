//! Acceptance suite against the testkit provider (BP-T150).
//!
//! One provider goes through its whole life on the route surface the dashboard uses: connect,
//! key check, a test lookup for each capability and each verdict, each failure state the worker
//! and the transport can reach, and disconnect. Every exchange runs through `FakeProvider`, so no
//! test opens a socket.

use guard_contracts::{ProviderCapabilityV1 as Cap, ProviderVerdictV1 as Verdict};

use super::*;
use crate::provider_integration_worker::ProviderWorker;

/// Milliseconds between paced calls, long enough for the 30 per minute bucket to refill.
const STEP_MS: u64 = 10_000;

const CLEAN: &str = r#"{"verdict":"clean"}"#;

fn path_of(capability: Cap) -> String {
    let slug = capability.as_str().trim_start_matches("browser.");
    format!("/v1/guard/{slug}")
}

/// The base manifest declaring every capability, each on its own path, with a caution verdict
/// added to the map.
fn every_capability() -> CompiledProviderIntegrationV1 {
    let mut manifest = provider();
    let template = manifest.capabilities[0].clone();
    let mut declared = Vec::new();
    for capability in Cap::ALL {
        let mut entry = template.clone();
        entry.capability = capability;
        entry.request.path = path_of(capability);
        let caution = ("suspicious".to_owned(), Verdict::Caution);
        entry.verdict_map.extend([caution]);
        declared.push(entry);
    }
    manifest.capabilities = declared;
    manifest
}

/// A fixture serving `every_capability`, connected with a key the provider accepted.
fn connected() -> Fixture {
    let mut fixture = Fixture::new();
    fixture.providers = vec![every_capability()];
    let proof = fixture.proof();
    let fake = FakeProvider::new(&[HOST], &key());
    fake.script_json(VERIFY, 200, "{}");
    let answer = fixture.connect(json!({"key": key(), "proof": proof}), &fake);
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(fixture.stored().unwrap().state, State::Connected);
    assert!(fixture.key_stored());
    fixture
}

fn origin(n: u64) -> String {
    format!("https://site{n}.example.com")
}

fn outcome(answer: &RouteAnswer) -> (u16, &str) {
    (answer.status, code(answer))
}

/// Runs the test route at `now_ms` the way the daemon edge does.
fn ask_at(
    fixture: &Fixture,
    worker: &mut ProviderWorker,
    fake: &FakeProvider,
    capability: Cap,
    origin: &str,
    now_ms: u64,
) -> RouteAnswer {
    let mut context = fixture.context();
    context.now_ms = now_ms;
    let body = json!({"capability": capability, "origin": origin});
    let bytes = serde_json::to_vec(&body).unwrap();
    let path = format!("{PREFIX}/{SHIELD}/test");
    assert!(is_test("POST", &path));
    run_test(worker, &context, &path, &bytes, &|_, send| send(fake))
}

fn ask(
    fixture: &Fixture,
    worker: &mut ProviderWorker,
    fake: &FakeProvider,
    capability: Cap,
    origin: &str,
) -> RouteAnswer {
    ask_at(fixture, worker, fake, capability, origin, NOW)
}

/// BPN-T100: a new connection asks for nothing. Every check starts out recording findings only.
#[test]
fn a_new_connection_starts_every_capability_in_its_trial() {
    use guard_contracts::ProviderEffectLevelV1 as Level;
    let fixture = connected();
    let settings =
        crate::provider_integration_store::capability_settings(&fixture.connection, SHIELD)
            .unwrap();
    for capability in Cap::ALL {
        assert_eq!(settings[&capability].effect_level, Level::Observe);
        assert!(!settings[&capability].require_fresh);
    }
}

#[test]
fn a_provider_connects_answers_every_capability_and_verdict_then_disconnects() {
    let mut fixture = connected();
    let verdicts = [
        ("clean", Verdict::Ok),
        ("suspicious", Verdict::Caution),
        ("malicious", Verdict::Danger),
        ("unrated", Verdict::Unknown),
    ];
    let mut n = 0;
    for capability in Cap::ALL {
        for (sent, verdict) in verdicts {
            n += 1;
            let label = format!("{} {sent}", capability.as_str());
            let fake = FakeProvider::new(&[HOST], &key());
            let reply = json!({"verdict": sent}).to_string();
            fake.script_json(&path_of(capability), 200, &reply);
            let mut worker = ProviderWorker::new();
            let site = origin(n);
            let answer = ask(&fixture, &mut worker, &fake, capability, &site);
            assert_eq!(answer.status, 200, "{label}: {}", answer.body);
            assert_eq!(answer.body["provider_id"], SHIELD, "{label}");
            assert_eq!(answer.body["capability"], json!(capability), "{label}");
            let signal = &answer.body["signal"];
            assert_eq!(signal["capability"], json!(capability), "{label}");
            assert_eq!(signal["verdict"], json!(verdict), "{label}");
            let requests = fake.requests();
            assert_eq!(requests.len(), 1, "{label}");
            assert_eq!(requests[0].method, "POST", "{label}");
            assert!(requests[0].key_matched, "{label}");
            let url = format!("https://{HOST}{}", path_of(capability));
            assert_eq!(requests[0].url, url, "{label}");
        }
    }

    let answer = fixture.disconnect();
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(fixture.stored(), None);
    assert!(!fixture.key_stored());
    let fake = FakeProvider::new(&[HOST], &key());
    let mut worker = ProviderWorker::new();
    let capability = Cap::OriginReputation;
    let site = origin(0);
    let answer = ask(&fixture, &mut worker, &fake, capability, &site);
    assert_eq!(outcome(&answer), (409, "provider_not_connected"));
    assert!(fake.requests().is_empty(), "not asked after disconnect");
}

#[test]
fn a_key_the_provider_refuses_at_connect_is_never_stored() {
    let mut fixture = Fixture::new();
    fixture.providers = vec![every_capability()];
    let proof = fixture.proof();
    let fake = FakeProvider::new(&[HOST], &key());
    fake.script_json(VERIFY, 401, "{}");
    let answer = fixture.connect(json!({"key": key(), "proof": proof}), &fake);
    assert_eq!(outcome(&answer), (400, "provider_key_invalid"));
    assert_eq!(fixture.stored(), None);
    assert!(!fixture.key_stored());
}

#[test]
fn a_key_revoked_later_marks_the_connection_and_stops_lookups() {
    let fixture = connected();
    let fake = FakeProvider::new(&[HOST], &key());
    let capability = Cap::OriginReputation;
    fake.script_json(&path_of(capability), 401, "{}");
    let mut worker = ProviderWorker::new();
    let answer = ask(&fixture, &mut worker, &fake, capability, &origin(1));
    assert_eq!(outcome(&answer), (400, "provider_key_invalid"));
    assert_eq!(answer.body["key_invalidated"], true);
    assert_eq!(fixture.stored().unwrap().state, State::KeyInvalid);

    let answer = ask(&fixture, &mut worker, &fake, capability, &origin(2));
    assert_eq!(outcome(&answer), (409, "provider_not_connected"));
    assert_eq!(fake.requests().len(), 1, "not tried again");
}

#[test]
fn each_failed_exchange_answers_its_own_code() {
    let big = "x".repeat(20_000);
    let cases: [(u16, &str, u16, &str); 4] = [
        (429, "{}", 429, "provider_rate_limited"),
        (500, "{}", 502, "provider_status_failed"),
        (200, "not json", 502, "provider_answer_invalid"),
        (200, big.as_str(), 502, "provider_response_too_large"),
    ];
    let fixture = connected();
    for (n, case) in cases.into_iter().enumerate() {
        let (status, body, route_status, error_code) = case;
        let capability = Cap::ALL[n % Cap::ALL.len()];
        let fake = FakeProvider::new(&[HOST], &key());
        fake.script_json(&path_of(capability), status, body);
        let mut worker = ProviderWorker::new();
        let site = origin(n as u64);
        let answer = ask(&fixture, &mut worker, &fake, capability, &site);
        assert_eq!(outcome(&answer), (route_status, error_code), "{status}");
        assert_eq!(fake.requests().len(), 1, "{error_code}");
        assert_eq!(fixture.stored().unwrap().state, State::Connected);
    }
}

#[test]
fn a_transport_failure_answers_its_own_code() {
    let fixture = connected();
    let capability = Cap::OriginReputation;
    let cases = [
        (ProviderClientError::Timeout, "provider_timeout"),
        (ProviderClientError::Blocked, "provider_blocked_by_policy"),
        (ProviderClientError::Transport, "provider_transport_failed"),
    ];
    for (n, (failure, error_code)) in cases.into_iter().enumerate() {
        let fake = FakeProvider::new(&[HOST], &key());
        fake.script(&path_of(capability), Err(failure));
        let mut worker = ProviderWorker::new();
        let site = origin(n as u64);
        let answer = ask(&fixture, &mut worker, &fake, capability, &site);
        assert_eq!(outcome(&answer), (502, error_code));
    }

    let elsewhere = FakeProvider::new(&["api.otherwatch.example"], &key());
    let mut worker = ProviderWorker::new();
    let answer = ask(&fixture, &mut worker, &elsewhere, capability, &origin(9));
    assert_eq!(outcome(&answer), (502, "provider_host_not_pinned"));
    assert!(elsewhere.requests().is_empty(), "never reached");
}

#[test]
fn a_burst_past_the_bucket_is_held_without_a_request() {
    let fixture = connected();
    let capability = Cap::PageDataRisk;
    let fake = FakeProvider::new(&[HOST], &key());
    let mut worker = ProviderWorker::new();
    for n in 0..3 {
        fake.script_json(&path_of(capability), 200, CLEAN);
        let answer = ask(&fixture, &mut worker, &fake, capability, &origin(n));
        assert_eq!(answer.status, 200, "{n}: {}", answer.body);
    }
    let answer = ask(&fixture, &mut worker, &fake, capability, &origin(3));
    assert_eq!(outcome(&answer), (429, "provider_rate_limited"));
    assert_eq!(fake.requests().len(), 3);
}

#[test]
fn a_failed_subject_waits_out_the_negative_cache() {
    let fixture = connected();
    let capability = Cap::DownloadReputation;
    let fake = FakeProvider::new(&[HOST], &key());
    fake.script_json(&path_of(capability), 500, "{}");
    let mut worker = ProviderWorker::new();
    let site = origin(1);
    let failed = ask(&fixture, &mut worker, &fake, capability, &site);
    assert_eq!(failed.status, 502, "{}", failed.body);

    let later = NOW + STEP_MS;
    let answer = ask_at(&fixture, &mut worker, &fake, capability, &site, later);
    assert_eq!(outcome(&answer), (503, "provider_recently_failed"));
    assert_eq!(fake.requests().len(), 1);

    fake.script_json(&path_of(capability), 200, CLEAN);
    let later = NOW + 61_000;
    let answer = ask_at(&fixture, &mut worker, &fake, capability, &site, later);
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(fake.requests().len(), 2);
}

#[test]
fn five_failures_in_a_row_open_the_circuit() {
    let fixture = connected();
    let capability = Cap::ScriptIntegrity;
    let fake = FakeProvider::new(&[HOST], &key());
    let mut worker = ProviderWorker::new();
    for n in 0..5 {
        fake.script_json(&path_of(capability), 500, "{}");
        let now = NOW + n * STEP_MS;
        let site = origin(n);
        let answer = ask_at(&fixture, &mut worker, &fake, capability, &site, now);
        assert_eq!(outcome(&answer), (502, "provider_status_failed"), "{n}");
    }
    let now = NOW + 5 * STEP_MS;
    let site = origin(5);
    let answer = ask_at(&fixture, &mut worker, &fake, capability, &site, now);
    assert_eq!(outcome(&answer), (503, "provider_circuit_open"));
    assert_eq!(fake.requests().len(), 5, "circuit open");
}

#[path = "provider_integration_key_leak_tests.rs"]
mod key_leak;
