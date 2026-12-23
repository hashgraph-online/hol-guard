use guard_contracts::{
    ProviderCapabilityV1 as Cap, ProviderConnectionStateV1 as State, ProviderInventoryV1,
    ProviderSignalStateV1, ProviderSignalV1, ProviderVerdictV1 as V, PROVIDER_SIGNAL_V1_VERSION,
};
use serde_json::{json, Value};

use super::*;
use crate::approval_browser_card::approval_browser_card;
use crate::provider_integration_noise::{
    mark_allowed_through, record_provider_effect, EffectRecord, RecordedEffect,
};
use crate::provider_integration_queue::{request_lookup, take_lookups, QUEUED_LOOKUP_TTL_MS};
use crate::provider_integration_quiet::accept_quiet;
use crate::provider_integration_routes::tests::{provider, SHIELD};
use crate::provider_integration_store::{
    ensure_provider_integration_schema, put_connection, put_signal, ProviderConnection,
};

const SITE: &str = "https://shop.example.com";
const OBSERVED: u64 = 600_000;
const EXPIRES: u64 = 1_200_000;

fn store(state: State, manifest_digest: &str) -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    ensure_provider_integration_schema(&connection).unwrap();
    put_connection(
        &connection,
        &ProviderConnection {
            provider_id: SHIELD.to_owned(),
            manifest_digest: manifest_digest.to_owned(),
            state,
            opt_in_facts: Vec::new(),
            connected_at_ms: 1_000,
            updated_at_ms: 1_000,
            last_verified_at_ms: Some(1_000),
        },
    )
    .unwrap();
    let (_, subject) = origin_subject(SITE).unwrap();
    put_signal(
        &connection,
        &ProviderSignalV1 {
            version: PROVIDER_SIGNAL_V1_VERSION,
            provider_id: SHIELD.to_owned(),
            capability: Cap::OriginReputation,
            subject,
            verdict: V::Danger,
            reason_codes: vec!["phishing".to_owned()],
            observed_at_ms: OBSERVED,
            expires_at_ms: EXPIRES,
            inventory: ProviderInventoryV1::ProviderSide,
            state: ProviderSignalStateV1::Fresh,
        },
    )
    .unwrap();
    connection
}

fn connected() -> Connection {
    store(State::Connected, &provider().manifest_digest)
}

#[test]
fn a_cached_answer_for_the_site_is_listed() {
    let rows = provider_rows(&connected(), &[provider()], SITE, OBSERVED + 1);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].provider_id, SHIELD);
    assert_eq!(rows[0].provider_name, "ExampleShield");
    assert_eq!(rows[0].verdict, V::Danger);
    assert_eq!(rows[0].state, ProviderSignalStateV1::Fresh);
    assert_eq!(rows[0].observed_at_ms, OBSERVED);
}

#[test]
fn the_same_origin_spelled_differently_finds_the_same_answer() {
    let rows = provider_rows(
        &connected(),
        &[provider()],
        "HTTPS://Shop.Example.Com:443/",
        OBSERVED + 1,
    );
    assert_eq!(rows.len(), 1);
}

#[test]
fn an_expired_answer_is_listed_as_stale() {
    let rows = provider_rows(&connected(), &[provider()], SITE, EXPIRES);
    assert_eq!(rows[0].state, ProviderSignalStateV1::Stale);
}

#[test]
fn a_connected_provider_with_no_answer_for_the_site_is_listed_as_unavailable() {
    let rows = provider_rows(
        &connected(),
        &[provider()],
        "https://other.example.org",
        OBSERVED + 1,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].provider_id, SHIELD);
    assert_eq!(rows[0].capability, Cap::OriginReputation);
    assert_eq!(rows[0].state, ProviderSignalStateV1::Unavailable);
    assert_eq!(rows[0].verdict, V::Unknown);
    assert!(rows[0].reason_labels.is_empty());
    assert_eq!(rows[0].observed_at_ms, 0, "no answer, so no answer time");
}

#[test]
fn a_lookup_still_queued_for_the_site_is_not_an_outage() {
    let store = connected();
    let other = "https://other.example.org";
    let queued = request_lookup(&store, SHIELD, Cap::OriginReputation, other, OBSERVED);
    assert!(queued.unwrap());
    let rows = |now: u64| provider_rows(&store, &[provider()], other, now);
    assert!(
        rows(OBSERVED + 1).is_empty(),
        "the worker has not sent it yet"
    );
    let lapsed = rows(OBSERVED + QUEUED_LOOKUP_TTL_MS + 1);
    assert_eq!(
        lapsed.len(),
        1,
        "an expired request no longer hides the outage"
    );
    assert_eq!(lapsed[0].state, ProviderSignalStateV1::Unavailable);
    take_lookups(&store, OBSERVED + 1, 8).unwrap();
    let sent = rows(OBSERVED + 1);
    assert_eq!(
        sent.len(),
        1,
        "a sent lookup that cached nothing is the outage"
    );
    assert_eq!(sent[0].state, ProviderSignalStateV1::Unavailable);
}

#[test]
fn a_disconnected_provider_or_a_changed_manifest_lists_nothing() {
    let now = OBSERVED + 1;
    let other = "https://other.example.org";
    let digest = provider().manifest_digest;
    for site in [SITE, other] {
        for state in [State::Disabled, State::KeyInvalid] {
            assert!(provider_rows(&store(state, &digest), &[provider()], site, now).is_empty());
        }
        let changed = store(State::Connected, &format!("{:064x}", 9));
        assert!(provider_rows(&changed, &[provider()], site, now).is_empty());
        assert!(
            provider_rows(&connected(), &[], site, now).is_empty(),
            "a provider that no longer ships lists nothing"
        );
    }
}

#[test]
fn a_store_without_provider_tables_or_a_private_origin_lists_nothing() {
    let bare = Connection::open_in_memory().unwrap();
    assert!(provider_rows(&bare, &[provider()], SITE, OBSERVED + 1).is_empty());
    assert!(provider_rows(
        &connected(),
        &[provider()],
        "http://127.0.0.1:3000",
        OBSERVED + 1
    )
    .is_empty());
    assert!(provider_rows(
        &connected(),
        &[provider()],
        "https://shop.example.test",
        OBSERVED + 1
    )
    .is_empty());
}

/// The fixture provider with a manifest label for its phishing reason.
fn labelled() -> CompiledProviderIntegrationV1 {
    let mut shield = provider();
    for declared in &mut shield.capabilities {
        if let Some(codes) = declared.reason_codes.as_mut() {
            let label = "Reported for phishing".to_owned();
            codes.labels.insert("phishing".to_owned(), label);
        }
    }
    shield
}

/// The person allowed `count` provider-caused phishing reviews of other sites through.
fn allow_through(connection: &Connection, first: u64, count: u64) {
    for n in first..first + count {
        let record = EffectRecord {
            provider_id: SHIELD.to_owned(),
            capability: Cap::OriginReputation,
            subject_digest: format!("{:064x}", 100 + n),
            revision: 1,
            effect: RecordedEffect::Review,
            reason_codes: vec!["phishing".to_owned()],
        };
        let at = OBSERVED - 1_000 + n;
        assert!(record_provider_effect(connection, &record, at).unwrap());
        let digest = &record.subject_digest;
        let marked = mark_allowed_through(connection, SHIELD, Cap::OriginReputation, digest, at);
        assert!(marked.unwrap());
    }
}

#[test]
fn the_third_allow_through_of_a_reason_offers_to_stop_asking_on_its_row() {
    let store = connected();
    let now = OBSERVED + 1;
    allow_through(&store, 0, 2);
    let rows = provider_rows(&store, &[labelled()], SITE, now);
    assert!(
        rows[0].quiet_offers.is_empty(),
        "two allow-throughs offer nothing"
    );

    allow_through(&store, 2, 1);
    let rows = provider_rows(&store, &[labelled()], SITE, now);
    let offer = BrowserCardQuietOfferV1 {
        reason_code: "phishing".to_owned(),
        reason_label: "Reported for phishing".to_owned(),
    };
    assert_eq!(rows[0].quiet_offers, vec![offer]);

    let unlabelled = provider_rows(&store, &[provider()], SITE, now);
    assert!(
        unlabelled[0].quiet_offers.is_empty(),
        "a reason without a manifest label is never offered"
    );
    let stale = provider_rows(&store, &[labelled()], SITE, EXPIRES);
    assert!(
        stale[0].quiet_offers.is_empty(),
        "a stale row offers nothing"
    );
    let other = "https://other.example.org";
    let unanswered = provider_rows(&store, &[labelled()], other, now);
    assert!(unanswered[0].quiet_offers.is_empty());

    let accepted = accept_quiet(&store, SHIELD, "phishing", now).unwrap();
    assert!(accepted.is_ok());
    let rows = provider_rows(&store, &[labelled()], SITE, now);
    assert!(
        rows[0].quiet_offers.is_empty(),
        "a quieted reason is not offered again"
    );
}

fn navigation(url: &str) -> Value {
    json!({
        "action_type": "mcp_tool",
        "tool_name": "mcp__playwright__browser_navigate",
        "raw_payload_redacted": {
            "tool_name": "mcp__playwright__browser_navigate",
            "tool_input": {"url": url},
        },
    })
}

#[test]
fn the_approval_card_carries_the_rows_for_its_site() {
    let store = connected();
    let rows = |origin: &str| provider_rows(&store, &[provider()], origin, OBSERVED + 1);
    let card = approval_browser_card(
        &navigation("https://shop.example.com/cart"),
        "claude-code",
        &Value::Null,
        &rows,
        &|_, _| false,
    )
    .expect("card");
    let findings = card["provider_findings"].as_array().expect("provider rows");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["provider_id"], SHIELD);
    assert_eq!(findings[0]["verdict"], "danger");

    let elsewhere = approval_browser_card(
        &navigation("https://other.example.org/"),
        "claude-code",
        &Value::Null,
        &rows,
        &|_, _| false,
    )
    .expect("card");
    let missing = elsewhere["provider_findings"]
        .as_array()
        .expect("provider rows");
    assert_eq!(missing.len(), 1, "no answer for the site lists the outage");
    assert_eq!(missing[0]["state"], "unavailable");
    assert_eq!(missing[0]["verdict"], "unknown");
}

#[test]
fn a_url_less_call_outside_the_granted_site_carries_the_rows_for_its_page() {
    let store = connected();
    let rows = |origin: &str| provider_rows(&store, &[provider()], origin, OBSERVED + 1);
    let click = json!({
        "action_type": "mcp_tool",
        "tool_name": "mcp__playwright__browser_click",
        "raw_payload_redacted": {
            "tool_name": "mcp__playwright__browser_click",
            "tool_input": {"ref": "e3"},
        },
    });
    let intent = json!({
        "target_origin": "https://shop.example.com",
        "origin_source": "page",
        "left_granted_site": true,
    });
    let card =
        approval_browser_card(&click, "claude-code", &intent, &rows, &|_, _| false).expect("card");
    assert_eq!(card["site"]["left_granted_site"], true);
    let findings = card["provider_findings"].as_array().expect("provider rows");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["provider_id"], SHIELD);
    assert_eq!(findings[0]["verdict"], "danger");
}

#[test]
fn the_snapshot_nests_in_a_caller_transaction_and_is_always_ended() {
    let store = connected();
    store.execute_batch("begin").unwrap();
    assert_eq!(
        provider_rows(&store, &[provider()], SITE, OBSERVED + 1).len(),
        1
    );
    assert!(
        !store.is_autocommit(),
        "the caller's transaction is still open"
    );
    store.execute_batch("commit").unwrap();
    assert_eq!(
        provider_rows(&store, &[provider()], SITE, OBSERVED + 1).len(),
        1
    );
    assert!(store.is_autocommit(), "no snapshot is left open");
}
