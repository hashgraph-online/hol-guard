//! The noise section of the provider detail (BP-T182): the page and `integrations status` read the
//! last seven days of what the provider did to decisions from the detail answer.

use guard_contracts::{ProviderCapabilityV1 as Cap, ProviderNoiseV1};

use super::*;
use crate::provider_integration_noise::{
    mark_allowed_through, record_provider_effect, EffectRecord, RecordedEffect, NOISE_WINDOW_MS,
};

use RecordedEffect::{Block, Quieted, Review, WouldHaveReviewed};

fn subject(n: u64) -> String {
    format!("{n:064x}")
}

fn record(fixture: &Fixture, n: u64, effect: RecordedEffect, codes: &[&str]) {
    let record = EffectRecord {
        provider_id: SHIELD.to_owned(),
        capability: Cap::OriginReputation,
        subject_digest: subject(n),
        revision: 1,
        effect,
        reason_codes: codes.iter().map(|code| (*code).to_owned()).collect(),
    };
    let added = record_provider_effect(&fixture.connection, &record, fixture.now_ms).unwrap();
    assert!(added);
}

fn noise(fixture: &mut Fixture) -> ProviderNoiseV1 {
    let detail = fixture.call("GET", &path(""), Value::Null);
    assert_eq!(detail.status, 200, "{}", detail.body);
    let parsed: ProviderDetailV1 = serde_json::from_value(detail.body).unwrap();
    parsed.noise
}

#[test]
fn a_quiet_provider_reports_an_empty_week() {
    let mut fixture = Fixture::connected();
    let noise = noise(&mut fixture);
    assert_eq!(noise.window_days, 7);
    assert_eq!(
        (noise.reviews, noise.allowed_through, noise.blocks),
        (0, 0, 0)
    );
    assert_eq!(noise.would_have_reviewed, 0);
    assert!(noise.quieted_reason_codes.is_empty());
}

#[test]
fn the_detail_counts_each_recorded_effect() {
    let mut fixture = Fixture::connected();
    record(&fixture, 1, Review, &["phishing"]);
    record(&fixture, 2, Review, &["phishing"]);
    record(&fixture, 3, Block, &["malware"]);
    record(&fixture, 4, WouldHaveReviewed, &["new_domain"]);
    record(&fixture, 5, Quieted, &["new_domain", "phishing"]);
    record(&fixture, 6, Quieted, &["new_domain"]);
    let allowed = subject(1);
    let cap = Cap::OriginReputation;
    let now = fixture.now_ms;
    assert!(mark_allowed_through(&fixture.connection, SHIELD, cap, &allowed, now).unwrap());

    let noise = noise(&mut fixture);
    assert_eq!(
        (noise.reviews, noise.allowed_through, noise.blocks),
        (2, 1, 1)
    );
    assert_eq!(noise.would_have_reviewed, 1);
    let quieted: Vec<(&str, u64)> = noise
        .quieted_reason_codes
        .iter()
        .map(|(code, count)| (code.as_str(), *count))
        .collect();
    assert_eq!(quieted, vec![("new_domain", 2), ("phishing", 1)]);
}

#[test]
fn effects_older_than_the_window_leave_the_detail() {
    let mut fixture = Fixture::connected();
    record(&fixture, 1, Block, &["malware"]);
    fixture.now_ms += NOISE_WINDOW_MS + 1;
    assert_eq!(noise(&mut fixture).blocks, 0);
}

#[test]
fn a_detail_without_noise_still_parses() {
    let mut fixture = Fixture::connected();
    let mut body = fixture.call("GET", &path(""), Value::Null).body;
    body.as_object_mut().unwrap().remove("noise");
    let parsed: ProviderDetailV1 = serde_json::from_value(body).unwrap();
    assert_eq!(parsed.noise, ProviderNoiseV1::default());
}
