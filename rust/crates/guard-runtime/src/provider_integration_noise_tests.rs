use guard_contracts::ProviderCapabilityV1 as Cap;

use super::*;
use crate::provider_integration_store::ensure_provider_integration_schema;

use RecordedEffect::{Block, Quieted, Review, WouldHaveReviewed};

const SHIELD: &str = "provider.exampleshield";
const OTHER: &str = "provider.otherwatch";
const NOW: u64 = 30 * 24 * 60 * 60 * 1000;

fn store() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    ensure_provider_integration_schema(&connection).unwrap();
    connection
}

fn digest(n: u64) -> String {
    format!("{n:064x}")
}

fn effect(provider_id: &str, subject: u64, revision: u64, effect: RecordedEffect) -> EffectRecord {
    EffectRecord {
        provider_id: provider_id.to_owned(),
        capability: Cap::OriginReputation,
        subject_digest: digest(subject),
        revision,
        effect,
        reason_codes: vec!["phishing".to_owned(), "new_domain".to_owned()],
    }
}

/// Records one effect of revision 1 at `NOW`.
fn add(connection: &Connection, provider_id: &str, subject: u64, kind: RecordedEffect) -> bool {
    add_at(connection, &effect(provider_id, subject, 1, kind), NOW)
}

fn add_at(connection: &Connection, record: &EffectRecord, now_ms: u64) -> bool {
    record_provider_effect(connection, record, now_ms).unwrap()
}

fn rows(connection: &Connection) -> i64 {
    connection
        .query_row("select count(*) from recent_provider_effects", [], |row| {
            row.get(0)
        })
        .unwrap()
}

fn summary(connection: &Connection, now_ms: u64) -> ProviderNoiseSummary {
    provider_noise_summary(connection, SHIELD, now_ms).unwrap()
}

#[test]
fn the_schema_check_still_passes_with_the_noise_table() {
    let connection = store();
    ensure_provider_integration_schema(&connection).unwrap();
    assert_eq!(rows(&connection), 0);
}

#[test]
fn one_row_per_subject_and_revision() {
    let connection = store();
    assert!(add(&connection, SHIELD, 1, Review));
    assert!(!add(&connection, SHIELD, 1, Review), "same answer again");
    assert!(add_at(&connection, &effect(SHIELD, 1, 2, Review), NOW));
    assert!(add(&connection, SHIELD, 2, Review));
    assert_eq!(summary(&connection, NOW).reviews, 3);
}

#[test]
fn the_summary_counts_each_effect_for_its_provider_only() {
    let connection = store();
    add(&connection, SHIELD, 1, Review);
    add(&connection, SHIELD, 2, Block);
    add(&connection, SHIELD, 3, WouldHaveReviewed);
    add(&connection, SHIELD, 4, Quieted);
    add(&connection, SHIELD, 5, Quieted);
    add(&connection, OTHER, 1, Review);
    let counted = summary(&connection, NOW);
    assert_eq!(counted.reviews, 1);
    assert_eq!(counted.blocks, 1);
    assert_eq!(counted.would_have_reviewed, 1);
    assert_eq!(counted.allowed_through, 0);
    let quieted = BTreeMap::from([("new_domain".to_owned(), 2), ("phishing".to_owned(), 2)]);
    assert_eq!(counted.quieted_reason_codes, quieted);
    assert_eq!(counted.effect_levels.len(), Cap::ALL.len());
}

#[test]
fn only_the_last_seven_days_count_and_older_rows_are_dropped() {
    let connection = store();
    add(&connection, SHIELD, 1, Review);
    let later = NOW + NOISE_WINDOW_MS + 1;
    assert_eq!(summary(&connection, later).reviews, 0);
    assert_eq!(rows(&connection), 1, "reading drops nothing");
    add_at(&connection, &effect(SHIELD, 2, 1, Review), later);
    assert_eq!(rows(&connection), 1, "the next write drops the old row");
    assert_eq!(summary(&connection, later).reviews, 1);
}

#[test]
fn rows_per_provider_are_capped() {
    let connection = store();
    let extra = 3_u64;
    let total = u64::try_from(MAX_EFFECTS_PER_PROVIDER).unwrap() + extra;
    for subject in 0..total {
        let at = NOW + subject;
        add_at(&connection, &effect(SHIELD, subject, 1, Review), at);
    }
    add(&connection, OTHER, 1, Review);
    assert_eq!(rows(&connection), MAX_EFFECTS_PER_PROVIDER + 1);
    let oldest: i64 = connection
        .query_row(
            "select min(at_ms) from recent_provider_effects where provider_id = ?1",
            [SHIELD],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(oldest, i64::try_from(NOW + extra).unwrap());
}

#[test]
fn allowed_through_marks_only_the_latest_review_once() {
    let connection = store();
    add(&connection, SHIELD, 1, Review);
    add_at(&connection, &effect(SHIELD, 1, 2, Review), NOW);
    add(&connection, SHIELD, 2, Block);
    let mark = |subject: u64| {
        let subject = digest(subject);
        let marked =
            mark_allowed_through(&connection, SHIELD, Cap::OriginReputation, &subject, NOW);
        marked.unwrap()
    };
    assert!(mark(1));
    // A second allow of the same answer never falls back to the older review.
    assert!(!mark(1), "the latest review is already allowed");
    assert!(!mark(2), "a block is never allowed through");
    assert!(!mark(3), "no review for the subject");
    let counted = summary(&connection, NOW);
    assert_eq!(counted.reviews, 2);
    assert_eq!(counted.allowed_through, 1);
}

#[test]
fn an_allowed_through_review_covers_only_within_the_window() {
    let connection = store();
    add(&connection, SHIELD, 1, Review);
    let subject = digest(1);
    let cap = Cap::OriginReputation;
    let marked = mark_allowed_through(&connection, SHIELD, cap, &subject, NOW);
    assert!(marked.unwrap());
    let covered = |now_ms: u64| allowed_through_reviews(&connection, cap, &subject, now_ms);
    assert_eq!(covered(NOW).unwrap(), vec![(SHIELD.to_owned(), 1)]);
    assert_eq!(covered(NOW + NOISE_WINDOW_MS).unwrap().len(), 1);
    assert!(covered(NOW + NOISE_WINDOW_MS + 1).unwrap().is_empty());
}

#[test]
fn bad_values_are_refused_before_writing() {
    let connection = store();
    let mut bad = effect("not a provider", 1, 1, Review);
    assert!(record_provider_effect(&connection, &bad, NOW).is_err());
    bad = effect(SHIELD, 1, 1, Review);
    bad.subject_digest = "https://shop.example.com".to_owned();
    assert!(record_provider_effect(&connection, &bad, NOW).is_err());
    bad = effect(SHIELD, 1, 0, Review);
    assert!(record_provider_effect(&connection, &bad, NOW).is_err());
    bad = effect(SHIELD, 1, 1, Review);
    bad.reason_codes = vec!["Not A Code".to_owned()];
    assert!(record_provider_effect(&connection, &bad, NOW).is_err());
    assert_eq!(rows(&connection), 0);
}

#[test]
fn a_damaged_effect_row_is_a_store_error() {
    let connection = store();
    add(&connection, SHIELD, 1, Review);
    connection
        .execute("update recent_provider_effects set effect = 'allow'", [])
        .unwrap();
    let read = provider_noise_summary(&connection, SHIELD, NOW);
    assert!(matches!(read, Err(ProviderStoreError::Schema(_))));
}

#[test]
fn a_store_without_the_table_records_and_counts_nothing() {
    let connection = Connection::open_in_memory().unwrap();
    assert!(!add(&connection, SHIELD, 1, Review));
    assert_eq!(forget_provider_effects(&connection, None).unwrap(), 0);
    let subject = digest(1);
    let marked = mark_allowed_through(&connection, SHIELD, Cap::OriginReputation, &subject, NOW);
    assert!(!marked.unwrap());
}

#[test]
fn forgetting_one_provider_keeps_the_others() {
    let connection = store();
    add(&connection, SHIELD, 1, Review);
    add(&connection, OTHER, 1, Review);
    let forgotten = forget_provider_effects(&connection, Some(SHIELD)).unwrap();
    assert_eq!(forgotten, 1);
    assert_eq!(rows(&connection), 1);
    assert_eq!(forget_provider_effects(&connection, None).unwrap(), 1);
    assert_eq!(rows(&connection), 0);
}
