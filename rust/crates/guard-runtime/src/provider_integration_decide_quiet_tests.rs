//! A quieted reason (BP-T177) in the decide step: the signal runs at `observe`, only when every one
//! of its reason codes is quieted, and never below a managed floor.

use guard_contracts::{
    ProviderCapabilityV1 as Cap, ProviderConnectionStateV1 as State,
    ProviderEffectLevelV1 as Level, ProviderInventoryV1, ProviderSignalStateV1, ProviderSignalV1,
    ProviderSubjectKindV1, ProviderSubjectV1, ProviderVerdictV1 as Verdict,
    PROVIDER_SIGNAL_V1_VERSION,
};
use guard_provider_integrations::noise::BaselineDecision::{Allow, Block, Review};
use rusqlite::params;
use serde_json::json;

use super::*;
use crate::provider_integration_quiet::{ensure_provider_quiet_schema, undo_quiet};
use crate::provider_integration_store::{
    ensure_provider_integration_schema, put_capability_setting, put_connection, put_signal,
    ProviderConnection,
};

const SHIELD: &str = "provider.exampleshield";
const OTHER: &str = "provider.otherwatch";
const NOW: u64 = 10_000_000;
const TWO_REASONS: &[&str] = &["phishing", "malware"];

fn digest(n: u64) -> String {
    format!("{n:064x}")
}

fn store(providers: &[&str]) -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    ensure_provider_integration_schema(&connection).unwrap();
    ensure_provider_quiet_schema(&connection).unwrap();
    for provider_id in providers {
        let stored = ProviderConnection {
            provider_id: (*provider_id).to_owned(),
            manifest_digest: digest(7),
            state: State::Connected,
            opt_in_facts: Vec::new(),
            connected_at_ms: 1_000,
            updated_at_ms: 1_000,
            last_verified_at_ms: Some(1_000),
        };
        put_connection(&connection, &stored).unwrap();
    }
    connection
}

fn cache(
    connection: &Connection,
    provider_id: &str,
    subject: u64,
    verdict: Verdict,
    reasons: &[&str],
) {
    let signal = ProviderSignalV1 {
        version: PROVIDER_SIGNAL_V1_VERSION,
        provider_id: provider_id.to_owned(),
        capability: Cap::OriginReputation,
        subject: ProviderSubjectV1 {
            kind: ProviderSubjectKindV1::Origin,
            digest: digest(subject),
        },
        verdict,
        reason_codes: reasons.iter().map(|reason| (*reason).to_owned()).collect(),
        observed_at_ms: NOW - 1_000,
        expires_at_ms: NOW + 60_000,
        inventory: ProviderInventoryV1::None,
        state: ProviderSignalStateV1::Fresh,
    };
    put_signal(connection, &signal).unwrap();
}

/// What accepting the card offer leaves in the store.
fn quiet(connection: &Connection, provider_id: &str, reason_code: &str) {
    connection
        .execute(
            "insert into quieted_provider_reasons (provider_id, reason_code, quieted, since_ms) \
             values (?1, ?2, 1, ?3)",
            params![provider_id, reason_code, 5_000_i64],
        )
        .unwrap();
}

fn enforce(connection: &Connection, provider_id: &str) {
    let setting = CapabilitySetting {
        effect_level: Level::Enforce,
        require_fresh: false,
    };
    put_capability_setting(connection, provider_id, Cap::OriginReputation, setting).unwrap();
}

fn provider(provider_id: &str) -> DecideProvider<'_> {
    DecideProvider {
        provider_id,
        verified: true,
    }
}

fn run_with(
    connection: &Connection,
    baseline: BaselineDecision,
    subject: u64,
    providers: &[DecideProvider<'_>],
    managed: &ManagedProviderSettings,
) -> ProviderDecision {
    let digest = digest(subject);
    let request = DecideRequest {
        baseline,
        capability: Cap::OriginReputation,
        subject_digest: &digest,
        providers,
        now_ms: NOW,
        managed,
    };
    decide(connection, &mut NoiseLedger::new(), &request).unwrap()
}

fn run(connection: &Connection, baseline: BaselineDecision, subject: u64) -> ProviderDecision {
    let none = ManagedProviderSettings::none();
    run_with(connection, baseline, subject, &[provider(SHIELD)], &none)
}

#[test]
fn a_quieted_reason_runs_at_observe_and_lowers_only_to_guards_own_decision() {
    let connection = store(&[SHIELD]);
    cache(&connection, SHIELD, 1, Verdict::Caution, &["new_domain"]);
    cache(&connection, SHIELD, 2, Verdict::Danger, &["phishing"]);
    enforce(&connection, SHIELD);
    assert_eq!(run(&connection, Allow, 1).decision, Review);
    assert_eq!(run(&connection, Allow, 2).decision, Block);

    quiet(&connection, SHIELD, "new_domain");
    quiet(&connection, SHIELD, "phishing");
    let caution = run(&connection, Allow, 1);
    assert_eq!(caution.decision, Allow);
    assert_eq!(caution.effect, ProviderEffect::WouldHaveReviewed);
    let danger = run(&connection, Allow, 2);
    assert_eq!(danger.decision, Allow);
    assert_eq!(danger.effect, ProviderEffect::WouldHaveReviewed);
    assert!(!danger.suspend_grants);
    // Guard's own review and block stay.
    assert_eq!(run(&connection, Review, 2).decision, Review);
    assert_eq!(run(&connection, Block, 2).decision, Block);
}

#[test]
fn one_reason_left_unquieted_keeps_the_configured_level() {
    let connection = store(&[SHIELD]);
    cache(&connection, SHIELD, 1, Verdict::Danger, TWO_REASONS);
    cache(&connection, SHIELD, 2, Verdict::Danger, &[]);
    quiet(&connection, SHIELD, "phishing");
    let decided = run(&connection, Allow, 1);
    assert_eq!(decided.decision, Review);
    assert!(decided.suspend_grants);
    // A signal with no reason code is never quieted.
    assert_eq!(run(&connection, Allow, 2).decision, Review);
}

#[test]
fn a_reason_quieted_for_one_provider_still_counts_from_another() {
    let connection = store(&[SHIELD, OTHER]);
    cache(&connection, SHIELD, 1, Verdict::Danger, &["phishing"]);
    cache(&connection, OTHER, 1, Verdict::Danger, &["phishing"]);
    quiet(&connection, SHIELD, "phishing");
    let none = ManagedProviderSettings::none();
    let both = [provider(SHIELD), provider(OTHER)];
    let decided = run_with(&connection, Allow, 1, &both, &none);
    assert_eq!(decided.decision, Review);
    assert!(decided.suspend_grants);
    assert_eq!(decided.answers.len(), 2);
}

#[test]
fn undo_restores_the_configured_level() {
    let connection = store(&[SHIELD]);
    cache(&connection, SHIELD, 1, Verdict::Danger, &["phishing"]);
    quiet(&connection, SHIELD, "phishing");
    assert_eq!(run(&connection, Allow, 1).decision, Allow);
    assert!(undo_quiet(&connection, SHIELD, "phishing", NOW).unwrap());
    assert_eq!(run(&connection, Allow, 1).decision, Review);
}

#[test]
fn a_managed_floor_holds_for_a_quieted_reason() {
    let connection = store(&[SHIELD]);
    cache(&connection, SHIELD, 1, Verdict::Danger, &["phishing"]);
    quiet(&connection, SHIELD, "phishing");
    let entry = json!({
        "provider_id": SHIELD,
        "capability": "browser.origin-reputation",
        "effect": "enforce"
    });
    let settings = json!({ "provider_integrations": [entry] });
    let object = settings.as_object().unwrap();
    for locked in [false, true] {
        let managed = ManagedProviderSettings::from_settings(object, locked).unwrap();
        let decided = run_with(&connection, Allow, 1, &[provider(SHIELD)], &managed);
        assert_eq!(decided.decision, Block, "locked: {locked}");
    }
}

#[test]
fn a_quieted_reason_does_not_make_its_capability_a_trial() {
    let connection = store(&[SHIELD]);
    cache(&connection, SHIELD, 1, Verdict::Danger, &["phishing"]);
    enforce(&connection, SHIELD);
    quiet(&connection, SHIELD, "phishing");
    assert!(!run(&connection, Allow, 1).answers[0].observed_only);

    let observe = CapabilitySetting {
        effect_level: Level::Observe,
        require_fresh: false,
    };
    put_capability_setting(&connection, SHIELD, Cap::OriginReputation, observe).unwrap();
    assert!(run(&connection, Allow, 1).answers[0].observed_only);
}
