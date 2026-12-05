use guard_contracts::ProviderCapabilityV1;
use rusqlite::{params, Connection};

use super::{mark_request_allowed, mark_requests_allowed, reviewed_subjects};
use crate::provider_integration_noise::{
    ensure_provider_noise_schema, provider_noise_summary, record_provider_effect, EffectRecord,
    RecordedEffect,
};
use crate::provider_integration_routes::origin_subject;
use crate::provider_integration_store::ensure_provider_integration_schema;

const SHIELD: &str = "provider.exampleshield";
const OTHER: &str = "provider.othershield";
const ORIGIN: &str = "https://shop.example.com";
const OTHER_ORIGIN: &str = "https://other.example.com";
const NOW: u64 = 1_800_000_000_000;
const PLAIN: &str = r#"["mcp-browser-navigation"]"#;
const EMPTY_ID: &str = r#"["provider-integration-review:"]"#;
const LOOKALIKE: &str = r#"["provider-integration-reviewer:x"]"#;
const NO_ORIGIN: &str = r#"{"risk_categories":[]}"#;
const REQUESTS: &str = "create table approval_requests (request_id text primary key, \
                        risk_signals_json text, browser_intent_json text)";

fn digest(origin: &str) -> String {
    origin_subject(origin).unwrap().1.digest
}

fn intent(origin: &str) -> String {
    format!(r#"{{"target_origin":"{origin}","risk_categories":[]}}"#)
}

fn reviewed_by(provider: &str) -> String {
    format!(r#"["mcp-browser-navigation","provider-integration-review:{provider}"]"#)
}

fn store() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    ensure_provider_integration_schema(&connection).unwrap();
    ensure_provider_noise_schema(&connection).unwrap();
    connection.execute_batch(REQUESTS).unwrap();
    connection
}

fn file_request(connection: &Connection, id: &str, signals: &str, origin: &str) {
    connection
        .execute(
            "insert into approval_requests values (?1, ?2, ?3)",
            params![id, signals, intent(origin)],
        )
        .unwrap();
}

fn record(connection: &Connection, provider: &str, revision: u64, effect: RecordedEffect) {
    let record = EffectRecord {
        provider_id: provider.to_owned(),
        capability: ProviderCapabilityV1::OriginReputation,
        subject_digest: digest(ORIGIN),
        revision,
        effect,
        reason_codes: vec!["phishing".to_owned()],
    };
    assert!(record_provider_effect(connection, &record, NOW).unwrap());
}

/// The provider's reviews and how many of them were allowed through.
fn allowed(connection: &Connection, provider: &str) -> (u64, u64) {
    let summary = provider_noise_summary(connection, provider, NOW + 1).unwrap();
    (summary.reviews, summary.allowed_through)
}

#[test]
fn reads_each_reviewing_provider_with_the_origin_subject() {
    let signals = format!(
        r#"["mcp-browser-navigation","provider-integration-review:{OTHER}",
            "provider-integration-review:{SHIELD}","provider-integration-review:{SHIELD}",
            "provider-integration-fresh-check-unavailable:{SHIELD}"]"#
    );
    let origin = intent(ORIGIN);
    let subjects = reviewed_subjects(Some(&signals), Some(&origin));
    let expected = vec![
        (SHIELD.to_owned(), digest(ORIGIN)),
        (OTHER.to_owned(), digest(ORIGIN)),
    ];
    assert_eq!(subjects, expected);
}

#[test]
fn reads_nothing_without_a_provider_review_or_an_origin() {
    let origin = intent(ORIGIN);
    let reviewed = reviewed_by(SHIELD);
    let cases: [(Option<&str>, Option<&str>); 8] = [
        (Some(PLAIN), Some(&origin)),
        (Some(EMPTY_ID), Some(&origin)),
        (Some(LOOKALIKE), Some(&origin)),
        (Some(&reviewed), None),
        (Some(&reviewed), Some(NO_ORIGIN)),
        (Some(&reviewed), Some("not json")),
        (Some("not json"), Some(&origin)),
        (None, Some(&origin)),
    ];
    for (signals, intent) in cases {
        assert!(
            reviewed_subjects(signals, intent).is_empty(),
            "{signals:?} {intent:?}"
        );
    }
}

#[test]
fn an_allowed_request_marks_the_provider_review_allowed_through() {
    let connection = store();
    record(&connection, SHIELD, 1, RecordedEffect::Review);
    record(&connection, OTHER, 1, RecordedEffect::Review);
    file_request(&connection, "req-1", &reviewed_by(SHIELD), ORIGIN);

    mark_request_allowed(&connection, "req-1", NOW);

    assert_eq!(allowed(&connection, SHIELD), (1, 1));
    // Only the provider the request names is marked.
    assert_eq!(allowed(&connection, OTHER), (1, 0));
    // Allowing it again counts nothing more: the one review is already allowed.
    mark_request_allowed(&connection, "req-1", NOW);
    assert_eq!(allowed(&connection, SHIELD), (1, 1));
}

#[test]
fn two_allowed_requests_for_one_answer_never_mark_an_older_review() {
    let connection = store();
    record(&connection, SHIELD, 1, RecordedEffect::Review);
    record(&connection, SHIELD, 2, RecordedEffect::Review);
    let reviewed = reviewed_by(SHIELD);
    file_request(&connection, "first", &reviewed, ORIGIN);
    file_request(&connection, "second", &reviewed, ORIGIN);

    mark_requests_allowed(&connection, &["first".to_owned(), "second".to_owned()]);

    // Both asked on revision 2. Revision 1 stays unallowed.
    assert_eq!(allowed(&connection, SHIELD), (2, 1));
}

#[test]
fn a_request_no_provider_reviewed_marks_nothing() {
    let connection = store();
    record(&connection, SHIELD, 1, RecordedEffect::Review);
    record(&connection, SHIELD, 2, RecordedEffect::WouldHaveReviewed);
    file_request(&connection, "plain", PLAIN, ORIGIN);
    let reviewed = reviewed_by(SHIELD);
    file_request(&connection, "elsewhere", &reviewed, OTHER_ORIGIN);

    mark_request_allowed(&connection, "plain", NOW);
    mark_request_allowed(&connection, "elsewhere", NOW);
    mark_request_allowed(&connection, "missing", NOW);

    assert_eq!(allowed(&connection, SHIELD), (1, 0));
}

#[test]
fn a_store_without_the_noise_table_is_left_alone() {
    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch(REQUESTS).unwrap();
    file_request(&connection, "req-1", &reviewed_by(SHIELD), ORIGIN);

    mark_request_allowed(&connection, "req-1", NOW);

    let tables: i64 = connection
        .query_row(
            "select count(*) from sqlite_master where name = 'recent_provider_effects'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 0);
}
