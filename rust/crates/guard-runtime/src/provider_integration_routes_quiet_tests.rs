//! The quiet routes (BP-T177): the offer shows on the detail after three allow-throughs, a preview
//! and a one-use proof accept it, and undo restores the configured level.

use guard_contracts::ProviderCapabilityV1 as Cap;

use super::*;
use crate::provider_integration_noise::{
    mark_allowed_through, record_provider_effect, EffectRecord, RecordedEffect,
};
use crate::provider_integration_routes::quiet::{QUIET_ALREADY, QUIET_NOT_OFFERED};

const REASON: &str = "phishing";

fn allow_through(fixture: &Fixture, n: u64) {
    let subject = format!("{n:064x}");
    let record = EffectRecord {
        provider_id: SHIELD.to_owned(),
        capability: Cap::OriginReputation,
        subject_digest: subject.clone(),
        revision: 1,
        effect: RecordedEffect::Review,
        reason_codes: vec![REASON.to_owned()],
    };
    let connection = &fixture.connection;
    let now = fixture.now_ms;
    assert!(record_provider_effect(connection, &record, now).unwrap());
    let cap = Cap::OriginReputation;
    assert!(mark_allowed_through(connection, SHIELD, cap, &subject, now).unwrap());
}

fn offered() -> Fixture {
    let fixture = Fixture::connected();
    for n in 1..=3 {
        allow_through(&fixture, n);
    }
    fixture
}

fn detail(fixture: &mut Fixture) -> ProviderDetailV1 {
    let answer = fixture.call("GET", &path(""), Value::Null);
    assert_eq!(answer.status, 200, "{}", answer.body);
    serde_json::from_value(answer.body).unwrap()
}

fn preview(fixture: &mut Fixture) -> RouteAnswer {
    let body = json!({ "reason_code": REASON });
    fixture.call("POST", &path("/quiet/preview"), body)
}

fn challenge(fixture: &mut Fixture) -> String {
    let answer = preview(fixture);
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(answer.body["reason_code"], REASON);
    answer.body["challenge"].as_str().unwrap().to_owned()
}

fn apply(fixture: &mut Fixture, proof: &str) -> RouteAnswer {
    let body = json!({ "reason_code": REASON, "proof": proof });
    fixture.call("POST", &path("/quiet"), body)
}

fn undo(fixture: &mut Fixture) -> RouteAnswer {
    let body = json!({ "reason_code": REASON });
    fixture.call("POST", &path("/quiet/undo"), body)
}

#[test]
fn the_detail_offers_a_reason_after_three_allow_throughs() {
    let mut fixture = Fixture::connected();
    allow_through(&fixture, 1);
    allow_through(&fixture, 2);
    assert!(detail(&mut fixture).quiet_offers.is_empty());
    allow_through(&fixture, 3);
    assert_eq!(detail(&mut fixture).quiet_offers, vec![REASON.to_owned()]);
}

#[test]
fn a_reason_not_on_offer_gets_no_challenge() {
    let mut fixture = Fixture::connected();
    allow_through(&fixture, 1);
    let answer = preview(&mut fixture);
    assert_eq!((answer.status, code(&answer)), (409, QUIET_NOT_OFFERED));
    assert_eq!(fixture.ledger.pending(), 0);
}

#[test]
fn preview_then_apply_quiets_the_reason_once() {
    let mut fixture = offered();
    let proof = challenge(&mut fixture);
    let answer = apply(&mut fixture, &proof);
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(answer.body["quieted"], true);
    assert_eq!(fixture.ledger.pending(), 0);

    let shown = detail(&mut fixture);
    assert!(shown.quiet_offers.is_empty());
    for setting in &shown.settings {
        assert_eq!(setting.quieted_reason_codes, vec![REASON.to_owned()]);
    }
    let again = apply(&mut fixture, &proof);
    assert_eq!((again.status, code(&again)), (403, PROOF_INVALID));
}

#[test]
fn a_wrong_proof_is_refused_and_quiets_nothing() {
    let mut fixture = offered();
    let _ = challenge(&mut fixture);
    let answer = apply(&mut fixture, "not-a-challenge");
    assert_eq!((answer.status, code(&answer)), (403, PROOF_INVALID));
    let shown = detail(&mut fixture);
    assert_eq!(shown.quiet_offers, vec![REASON.to_owned()]);
    assert!(shown.settings[0].quieted_reason_codes.is_empty());
}

#[test]
fn a_proof_for_another_reason_is_refused() {
    let mut fixture = offered();
    let proof = challenge(&mut fixture);
    let body = json!({ "reason_code": "malware", "proof": proof });
    let answer = fixture.call("POST", &path("/quiet"), body);
    assert_eq!((answer.status, code(&answer)), (403, PROOF_INVALID));
    assert_eq!(fixture.ledger.pending(), 0);
}

#[test]
fn a_quieted_reason_is_refused_a_second_preview() {
    let mut fixture = offered();
    let proof = challenge(&mut fixture);
    assert_eq!(apply(&mut fixture, &proof).status, 200);
    let answer = preview(&mut fixture);
    assert_eq!((answer.status, code(&answer)), (409, QUIET_ALREADY));
}

#[test]
fn undo_restores_the_reason_and_needs_no_proof() {
    let mut fixture = offered();
    let proof = challenge(&mut fixture);
    assert_eq!(apply(&mut fixture, &proof).status, 200);

    let answer = undo(&mut fixture);
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(answer.body["undone"], true);
    let shown = detail(&mut fixture);
    assert!(shown.settings[0].quieted_reason_codes.is_empty());
    assert!(shown.quiet_offers.is_empty());
    assert_eq!(undo(&mut fixture).body["undone"], false);
}

#[test]
fn malformed_quiet_bodies_are_refused() {
    let mut fixture = offered();
    let bad = json!({ "reason_code": "Not A Code" });
    let answer = fixture.call("POST", &path("/quiet/preview"), bad);
    assert_eq!((answer.status, code(&answer)), (400, INVALID_REQUEST));
    let extra = json!({ "reason_code": REASON, "extra": 1 });
    let answer = fixture.call("POST", &path("/quiet/undo"), extra);
    assert_eq!((answer.status, code(&answer)), (400, INVALID_REQUEST));
}
