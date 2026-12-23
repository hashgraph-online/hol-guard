//! Provider answers against a temporary grant (BP-T127).
//!
//! The MCP pass applies a bounded temporary grant before the provider floor, so a grant has already
//! turned Guard's review into an allow, sourced `temporary-mcp-grant`, when the floor reads the
//! cache. A fresh `danger` must still review that call (and block it when enforced), which is how a
//! grant is suspended for the subject while the answer is fresh. A verified `caution` reviews it
//! too. Every other answer leaves the grant answering.

use super::*;

const GRANT_SOURCE: &str = "temporary-mcp-grant";

fn granted() -> Current {
    Current {
        source: GRANT_SOURCE.to_owned(),
        summary: "A time-bounded approval covers this routine MCP capability.".to_owned(),
        ..current(GuardAction::Allow)
    }
}

fn level(connection: &Connection, effect_level: Level) {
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

fn run_granted(connection: &Connection, verified: bool, now_ms: u64) -> Current {
    let mut shield = provider();
    shield.verified = verified;
    let providers = [shield];
    floor(&Floor {
        connection,
        providers: &providers,
        managed: Some(&ManagedProviderSettings::none()),
        origin: SITE,
        scripts: &[],
        now_ms,
        current: granted(),
        noise: None,
    })
}

fn grant_answers(result: &Current) {
    assert_eq!(result.action, GuardAction::Allow);
    assert_eq!(result.source, GRANT_SOURCE);
    assert_eq!(result.signals, vec!["browser-navigation".to_owned()]);
}

#[test]
fn a_fresh_danger_answer_suspends_a_temporary_grant() {
    for verified in [false, true] {
        let connection = connected(V::Danger);
        let reviewed = run_granted(&connection, verified, NOW);
        assert_eq!(reviewed.action, GuardAction::Review, "verified {verified}");
        assert_eq!(reviewed.source, PROVIDER_REVIEW_SOURCE);
        assert!(reviewed
            .signals
            .contains(&format!("{PROVIDER_REVIEW_SOURCE}:{SHIELD}")));

        enforce(&connection);
        let blocked = run_granted(&connection, verified, NOW);
        assert_eq!(blocked.action, GuardAction::Block, "verified {verified}");
        assert_eq!(blocked.source, PROVIDER_BLOCK_SOURCE);
    }
}

#[test]
fn an_expired_danger_answer_holds_the_grant_for_a_fresh_check() {
    let connection = connected(V::Danger);
    let held = run_granted(&connection, true, EXPIRES);
    assert_eq!(held.action, GuardAction::Review);
    assert_eq!(held.source, PROVIDER_FRESH_CHECK_SOURCE);
}

#[test]
fn a_clock_before_the_danger_answer_was_observed_is_not_expiry() {
    grant_answers(&run_granted(&connected(V::Danger), true, OBSERVED - 1));
}

#[test]
fn the_grant_answers_again_once_a_caution_answer_is_no_longer_fresh() {
    let connection = connected(V::Caution);
    grant_answers(&run_granted(&connection, true, EXPIRES));
    grant_answers(&run_granted(&connection, true, OBSERVED - 1));
}

#[test]
fn a_danger_answer_under_observe_leaves_the_grant_answering() {
    let connection = connected(V::Danger);
    level(&connection, Level::Observe);
    for verified in [false, true] {
        grant_answers(&run_granted(&connection, verified, NOW));
    }
}

#[test]
fn a_verified_caution_reviews_a_granted_call_and_any_other_is_only_a_finding() {
    let connection = connected(V::Caution);
    let reviewed = run_granted(&connection, true, NOW);
    assert_eq!(reviewed.action, GuardAction::Review);
    assert_eq!(reviewed.source, PROVIDER_REVIEW_SOURCE);
    grant_answers(&run_granted(&connection, false, NOW));

    // A caution never blocks, even with provider blocks enforced.
    enforce(&connection);
    let enforced = run_granted(&connection, true, NOW);
    assert_eq!(enforced.action, GuardAction::Review);
    grant_answers(&run_granted(&connection, false, NOW));
}

#[test]
fn an_ok_or_unknown_answer_leaves_the_grant_answering() {
    for verdict in [V::Ok, V::Unknown] {
        let connection = connected(verdict);
        for effect_level in [Level::Observe, Level::Tighten, Level::Enforce] {
            level(&connection, effect_level);
            for verified in [false, true] {
                grant_answers(&run_granted(&connection, verified, NOW));
            }
        }
    }
}
