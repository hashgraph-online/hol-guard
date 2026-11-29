//! BP-T182: the provider floor records what each answer did for the noise view.

use super::*;
use crate::provider_integration_noise::{mark_allowed_through, provider_noise_summary};
use crate::provider_integration_purge::forget_all_providers;
use crate::provider_integration_routes::origin_subject;
use crate::provider_integration_store::forget_provider;

fn set_level(connection: &Connection, effect_level: Level) {
    put_capability_setting(
        connection,
        SHIELD,
        Cap::OriginReputation,
        CapabilitySetting {
            effect_level,
            require_fresh: false,
        },
    )
    .unwrap();
}

fn recorded(connection: &Connection) -> i64 {
    connection
        .query_row("select count(*) from recent_provider_effects", [], |row| {
            row.get(0)
        })
        .unwrap()
}

#[test]
fn a_provider_review_is_recorded_once_per_answer() {
    let connection = connected(V::Danger);
    for _ in 0..3 {
        let result = run(&connection, SITE, NOW, GuardAction::Allow);
        assert_eq!(result.source, PROVIDER_REVIEW_SOURCE);
    }
    let summary = provider_noise_summary(&connection, SHIELD, NOW).unwrap();
    assert_eq!(summary.reviews, 1, "one review per subject per answer");
    assert_eq!(summary.blocks, 0);
    assert_eq!(summary.allowed_through, 0);
    assert_eq!(
        summary.effect_levels.get(&Cap::OriginReputation),
        Some(&Level::Tighten)
    );
}

#[test]
fn an_enforced_block_is_recorded_as_a_block() {
    let connection = connected(V::Danger);
    set_level(&connection, Level::Enforce);
    let result = run(&connection, SITE, NOW, GuardAction::Allow);
    assert_eq!(result.source, PROVIDER_BLOCK_SOURCE);
    let summary = provider_noise_summary(&connection, SHIELD, NOW).unwrap();
    assert_eq!(summary.blocks, 1);
    assert_eq!(summary.reviews, 0);
}

#[test]
fn observe_records_the_review_it_held_back() {
    let connection = connected(V::Danger);
    set_level(&connection, Level::Observe);
    let result = run(&connection, SITE, NOW, GuardAction::Allow);
    unchanged(&result, GuardAction::Allow);
    let summary = provider_noise_summary(&connection, SHIELD, NOW).unwrap();
    assert_eq!(summary.would_have_reviewed, 1);
    assert_eq!(summary.reviews, 0);
}

fn run_as(connection: &Connection, verified: bool) -> Current {
    let mut shield = provider();
    shield.verified = verified;
    let providers = [shield];
    floor(&Floor {
        connection,
        providers: &providers,
        managed: Some(&ManagedProviderSettings::none()),
        origin: SITE,
        now_ms: NOW,
        current: current(GuardAction::Allow),
    })
}

#[test]
fn an_unverified_caution_is_recorded_as_a_quieted_code() {
    let connection = connected(V::Caution);
    unchanged(&run_as(&connection, false), GuardAction::Allow);
    let summary = provider_noise_summary(&connection, SHIELD, NOW).unwrap();
    assert_eq!(summary.reviews, 0);
    assert_eq!(summary.quieted_reason_codes.get("phishing"), Some(&1));
}

#[test]
fn a_verified_caution_review_is_recorded_as_a_review() {
    let connection = connected(V::Caution);
    assert_eq!(run_as(&connection, true).action, GuardAction::Review);
    let summary = provider_noise_summary(&connection, SHIELD, NOW).unwrap();
    assert_eq!(summary.reviews, 1);
    assert!(summary.quieted_reason_codes.is_empty());
}

fn allow_through(connection: &Connection) {
    let (_, subject) = origin_subject(SITE).unwrap();
    let cap = Cap::OriginReputation;
    let marked = mark_allowed_through(connection, SHIELD, cap, &subject.digest, NOW);
    assert!(marked.unwrap());
}

#[test]
fn a_verified_caution_the_user_allowed_through_does_not_ask_again() {
    let connection = connected(V::Caution);
    assert_eq!(run_as(&connection, true).action, GuardAction::Review);
    // Not yet allowed through: the next call on the subject asks again.
    assert_eq!(run_as(&connection, true).action, GuardAction::Review);
    allow_through(&connection);
    unchanged(&run_as(&connection, true), GuardAction::Allow);
    // Guard's own review stays.
    let mut shield = provider();
    shield.verified = true;
    let providers = [shield];
    let reviewed = floor(&Floor {
        connection: &connection,
        providers: &providers,
        managed: Some(&ManagedProviderSettings::none()),
        origin: SITE,
        now_ms: NOW,
        current: current(GuardAction::Review),
    });
    assert_eq!(reviewed.action, GuardAction::Review);
}

#[test]
fn a_danger_the_user_allowed_through_still_asks() {
    let connection = connected(V::Danger);
    assert_eq!(run_as(&connection, true).source, PROVIDER_REVIEW_SOURCE);
    allow_through(&connection);
    assert_eq!(run_as(&connection, true).source, PROVIDER_REVIEW_SOURCE);
}

#[test]
fn answers_that_change_nothing_are_not_recorded() {
    for verdict in [V::Ok, V::Unknown] {
        let connection = connected(verdict);
        run(&connection, SITE, NOW, GuardAction::Allow);
        assert_eq!(recorded(&connection), 0, "{verdict:?}");
    }
    // A review Guard raises anyway is not provider-caused.
    let connection = connected(V::Danger);
    run(&connection, SITE, NOW, GuardAction::Review);
    assert_eq!(recorded(&connection), 0);
    // An expired answer has no effect.
    let connection = connected(V::Danger);
    run(&connection, SITE, EXPIRES + 1, GuardAction::Allow);
    assert_eq!(recorded(&connection), 0);
}

#[test]
fn recording_keeps_the_connection_busy_timeout() {
    let connection = connected(V::Danger);
    connection
        .busy_timeout(Duration::from_millis(4_321))
        .unwrap();
    run(&connection, SITE, NOW, GuardAction::Allow);
    assert_eq!(recorded(&connection), 1);
    let timeout: i64 = connection
        .query_row("pragma busy_timeout", [], |row| row.get(0))
        .unwrap();
    assert_eq!(timeout, 4_321);
}

#[test]
fn disconnect_forgets_the_record() {
    let connection = connected(V::Danger);
    run(&connection, SITE, NOW, GuardAction::Allow);
    assert_eq!(recorded(&connection), 1);
    assert!(forget_provider(&connection, SHIELD).unwrap());
    assert_eq!(recorded(&connection), 0);
}

#[test]
fn the_purge_forgets_the_record() {
    let connection = connected(V::Danger);
    run(&connection, SITE, NOW, GuardAction::Allow);
    assert_eq!(recorded(&connection), 1);
    assert_eq!(forget_all_providers(&connection).unwrap(), 1);
    assert_eq!(recorded(&connection), 0);
}
