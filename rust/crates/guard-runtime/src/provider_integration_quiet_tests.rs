use guard_contracts::{ProviderCapabilityV1, PROVIDER_OVERRIDE_WINDOW_MS};
use guard_provider_integrations::overrides::OverrideRefusal;
use rusqlite::Connection;

use super::{accept_quiet, quiet_offers, quieted_reasons, undo_quiet};
use crate::provider_integration_noise::{
    forget_provider_effects, mark_allowed_through, record_provider_effect, EffectRecord,
    RecordedEffect,
};
use crate::provider_integration_store::{ensure_provider_integration_schema, ProviderStoreError};

const SHIELD: &str = "provider.exampleshield";
const OTHER: &str = "provider.othershield";
const PHISHING: &str = "phishing";
const SCAM: &str = "scam";
const NOW: u64 = 1_800_000_000_000;
const MINUTE: u64 = 60_000;

fn store() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    ensure_provider_integration_schema(&connection).unwrap();
    connection
}

fn subject(n: u64) -> String {
    format!("{n:064x}")
}

fn review(provider: &str, n: u64, codes: &[&str]) -> EffectRecord {
    EffectRecord {
        provider_id: provider.to_owned(),
        capability: ProviderCapabilityV1::OriginReputation,
        subject_digest: subject(n),
        revision: 1,
        effect: RecordedEffect::Review,
        reason_codes: codes.iter().map(|code| (*code).to_owned()).collect(),
    }
}

/// One provider-caused review of a fresh subject, allowed through by the user at `at`.
fn allow(connection: &Connection, provider: &str, n: u64, codes: &[&str], at: u64) {
    let record = review(provider, n, codes);
    assert!(record_provider_effect(connection, &record, at).unwrap());
    let capability = ProviderCapabilityV1::OriginReputation;
    let digest = record.subject_digest;
    let marked = mark_allowed_through(connection, provider, capability, &digest, at);
    assert!(marked.unwrap());
}

fn three_allows(connection: &Connection, provider: &str, first: u64, at: u64) {
    for n in first..first + 3 {
        allow(connection, provider, n, &[PHISHING], at + n);
    }
}

fn offers(connection: &Connection, provider: &str) -> Vec<String> {
    quiet_offers(connection, provider, NOW).unwrap()
}

fn quieted(connection: &Connection, provider: &str) -> Vec<String> {
    quieted_reasons(connection, provider).unwrap()
}

fn accept(connection: &Connection, provider: &str, at: u64) -> Result<(), OverrideRefusal> {
    accept_quiet(connection, provider, PHISHING, at).unwrap()
}

fn invalid<T>(result: Result<T, ProviderStoreError>) -> Option<&'static str> {
    match result {
        Err(ProviderStoreError::Invalid(field)) => Some(field),
        _ => None,
    }
}

fn phishing() -> Vec<String> {
    vec![PHISHING.to_owned()]
}

#[test]
fn the_offer_shows_at_three_allow_throughs_of_one_reason() {
    let connection = store();
    allow(&connection, SHIELD, 1, &[PHISHING, SCAM], NOW - 3);
    allow(&connection, SHIELD, 2, &[PHISHING], NOW - 2);
    assert!(offers(&connection, SHIELD).is_empty());

    allow(&connection, SHIELD, 3, &[PHISHING], NOW - 1);

    assert_eq!(offers(&connection, SHIELD), phishing());
    // Another provider's allows are its own.
    assert!(offers(&connection, OTHER).is_empty());
}

#[test]
fn a_review_the_user_did_not_allow_never_counts() {
    let connection = store();
    allow(&connection, SHIELD, 1, &[PHISHING], NOW - 2);
    allow(&connection, SHIELD, 2, &[PHISHING], NOW - 1);
    let record = review(SHIELD, 3, &[PHISHING]);
    assert!(record_provider_effect(&connection, &record, NOW).unwrap());

    assert!(offers(&connection, SHIELD).is_empty());
}

#[test]
fn allows_older_than_the_window_do_not_count() {
    let connection = store();
    let old = NOW - PROVIDER_OVERRIDE_WINDOW_MS;
    allow(&connection, SHIELD, 1, &[PHISHING], old);
    allow(&connection, SHIELD, 2, &[PHISHING], old);
    allow(&connection, SHIELD, 3, &[PHISHING], NOW - 1);

    assert!(offers(&connection, SHIELD).is_empty());
}

#[test]
fn quieting_is_never_automatic() {
    let connection = store();
    allow(&connection, SHIELD, 1, &[PHISHING], NOW - 3);
    allow(&connection, SHIELD, 2, &[PHISHING], NOW - 2);

    let refused = accept(&connection, SHIELD, NOW);
    assert_eq!(refused, Err(OverrideRefusal::NotOffered));
    assert!(quieted(&connection, SHIELD).is_empty());
    // Three allows only put the offer on the card; nothing is quieted until it is accepted.
    allow(&connection, SHIELD, 3, &[PHISHING], NOW - 1);
    assert_eq!(offers(&connection, SHIELD), phishing());
    assert!(quieted(&connection, SHIELD).is_empty());
}

#[test]
fn an_accepted_offer_is_listed_and_undo_restores_it() {
    let connection = store();
    three_allows(&connection, SHIELD, 1, NOW - MINUTE);

    assert_eq!(accept(&connection, SHIELD, NOW), Ok(()));
    assert_eq!(quieted(&connection, SHIELD), phishing());
    assert!(offers(&connection, SHIELD).is_empty());
    let again = accept(&connection, SHIELD, NOW);
    assert_eq!(again, Err(OverrideRefusal::AlreadyQuieted));

    assert!(undo_quiet(&connection, SHIELD, PHISHING, NOW).unwrap());
    assert!(quieted(&connection, SHIELD).is_empty());
    assert!(!undo_quiet(&connection, SHIELD, PHISHING, NOW).unwrap());
    // The count starts again: the allows from before the undo never bring the offer back.
    assert!(offers(&connection, SHIELD).is_empty());
    let refused = accept(&connection, SHIELD, NOW);
    assert_eq!(refused, Err(OverrideRefusal::NotOffered));
}

#[test]
fn three_fresh_allows_after_an_undo_bring_the_offer_back() {
    let connection = store();
    three_allows(&connection, SHIELD, 1, NOW - 10 * MINUTE);
    let undone_at = NOW - 5 * MINUTE;
    assert_eq!(accept(&connection, SHIELD, undone_at), Ok(()));
    let undone = undo_quiet(&connection, SHIELD, PHISHING, undone_at);
    assert!(undone.unwrap());

    three_allows(&connection, SHIELD, 10, NOW - MINUTE);

    assert_eq!(offers(&connection, SHIELD), phishing());
    assert_eq!(accept(&connection, SHIELD, NOW), Ok(()));
    assert_eq!(quieted(&connection, SHIELD), phishing());
}

#[test]
fn disconnect_and_purge_drop_the_quieted_reasons() {
    let connection = store();
    three_allows(&connection, SHIELD, 1, NOW - MINUTE);
    three_allows(&connection, OTHER, 10, NOW - MINUTE);
    assert_eq!(accept(&connection, SHIELD, NOW), Ok(()));
    assert_eq!(accept(&connection, OTHER, NOW), Ok(()));

    forget_provider_effects(&connection, Some(SHIELD)).unwrap();
    assert!(quieted(&connection, SHIELD).is_empty());
    assert_eq!(quieted(&connection, OTHER), phishing());

    forget_provider_effects(&connection, None).unwrap();
    assert!(quieted(&connection, OTHER).is_empty());
}

#[test]
fn an_invalid_provider_or_reason_is_refused() {
    let connection = store();
    let bad_provider = accept_quiet(&connection, "Not A Provider", PHISHING, NOW);
    assert_eq!(invalid(bad_provider), Some("provider_id"));
    let bad_reason = undo_quiet(&connection, SHIELD, "Not-A-Code", NOW);
    assert_eq!(invalid(bad_reason), Some("reason_code"));
    let no_provider = quiet_offers(&connection, "", NOW);
    assert_eq!(invalid(no_provider), Some("provider_id"));
}

#[test]
fn a_store_without_the_tables_reads_nothing_quieted() {
    let connection = Connection::open_in_memory().unwrap();

    assert!(offers(&connection, SHIELD).is_empty());
    assert!(quieted(&connection, SHIELD).is_empty());
    assert!(!undo_quiet(&connection, SHIELD, PHISHING, NOW).unwrap());
    assert!(accept_quiet(&connection, SHIELD, PHISHING, NOW).is_err());
}
