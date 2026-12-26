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
        scripts: &[],
        now_ms: NOW,
        current: current(GuardAction::Allow),
        noise: None,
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
        scripts: &[],
        now_ms: NOW,
        current: current(GuardAction::Review),
        noise: None,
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

fn run_in(connection: &Connection, call: NoiseCall) -> Current {
    let mut shield = provider();
    shield.verified = true;
    let providers = [shield];
    let result = floor(&Floor {
        connection,
        providers: &providers,
        managed: Some(&ManagedProviderSettings::none()),
        origin: SITE,
        scripts: &[],
        now_ms: NOW,
        current: current(GuardAction::Allow),
        noise: Some(&call),
    });
    call.commit();
    result
}

#[test]
fn a_session_stops_asking_about_caution_at_the_cap() {
    // BP-T127: three verified caution reviews per provider per session, then a finding.
    let connection = connected(V::Caution);
    let session = format!("{:032x}", 0xca07_0001_u64);
    let cap = guard_contracts::PROVIDER_CAUTION_REVIEWS_PER_SESSION;
    for _ in 0..cap {
        let call = NoiseCall::open(Some(&session)).unwrap();
        assert_eq!(run_in(&connection, call).action, GuardAction::Review);
    }
    let call = NoiseCall::open(Some(&session)).unwrap();
    unchanged(&run_in(&connection, call), GuardAction::Allow);
    // Another session, and a call with no session, still ask.
    let other = NoiseCall::open(Some(&format!("{:032x}", 0xca07_0002_u64))).unwrap();
    assert_eq!(run_in(&connection, other).action, GuardAction::Review);
    assert_eq!(run_as(&connection, true).action, GuardAction::Review);
}

#[test]
fn a_session_never_caps_danger() {
    let connection = connected(V::Danger);
    let session = format!("{:032x}", 0xda90_0001_u64);
    for _ in 0..guard_contracts::PROVIDER_CAUTION_REVIEWS_PER_SESSION + 2 {
        let call = NoiseCall::open(Some(&session)).unwrap();
        assert_eq!(run_in(&connection, call).source, PROVIDER_REVIEW_SOURCE);
    }
}

#[test]
fn no_shipped_provider_leaves_the_call_as_guard_decided() {
    // This build ships no provider manifest and the test process starts with no fixture origin, so
    // neither the hook nor the relay opens or reads anything for a provider, whatever the call.
    assert!(served_providers().is_empty());
    let connection = connected(V::Danger);
    let ctx = Ctx {
        observations: &[],
        lookup: None,
        memo: None,
        catalog: None,
        provider_store: Some(&connection),
        page_url: None,
        page_script_hashes: &[],
    };
    let subject = McpToolPolicySubjectV1 {
        config: serde_json::Map::new(),
        workspace: None,
        artifact: guard_contracts::BrowserMcpArtifactV1 {
            name: "playwright".to_owned(),
            command: Some("browser_navigate".to_owned()),
            metadata: serde_json::Map::new(),
        },
        artifact_type: "mcp_tool".to_owned(),
        artifact_id: "codex:project:playwright:browser_navigate".to_owned(),
        harness: "codex".to_owned(),
        publisher: None,
        artifact_hash: "exact-hash".to_owned(),
        arguments: guard_contracts::McpToolArgumentsV1::Mapping {
            entries: Default::default(),
        },
        extension: None,
        noise_session: None,
    };
    for action in [GuardAction::Allow, GuardAction::Review, GuardAction::Block] {
        let result = with_provider_floor(
            &ctx,
            &subject,
            None,
            current(action),
            &mut AfterFloor::default(),
        );
        unchanged(&result, action);
    }
    assert!(open_provider_store(None).is_none());
}

#[test]
fn only_observe_compares_answers_with_guards_own_decision() {
    use crate::provider_integration_compared::provider_comparison;
    let compared = |connection: &Connection| {
        let found = provider_comparison(connection, SHIELD, Cap::OriginReputation).unwrap();
        (found.compared, found.agreed, found.provider_only)
    };
    let connection = connected(V::Danger);
    run(&connection, SITE, NOW, GuardAction::Allow);
    assert_eq!(
        compared(&connection),
        (0, 0, 0),
        "tighten is past the trial"
    );

    set_level(&connection, Level::Observe);
    for _ in 0..3 {
        let result = run(&connection, SITE, NOW, GuardAction::Allow);
        unchanged(&result, GuardAction::Allow);
    }
    assert_eq!(compared(&connection), (1, 0, 1), "one ask it would add");

    let agreeing = connected(V::Danger);
    set_level(&agreeing, Level::Observe);
    let result = run(&agreeing, SITE, NOW, GuardAction::Review);
    unchanged(&result, GuardAction::Review);
    assert_eq!(compared(&agreeing), (1, 1, 0));

    let silent = connected(V::Unknown);
    set_level(&silent, Level::Observe);
    run(&silent, SITE, NOW, GuardAction::Allow);
    assert_eq!(compared(&silent), (0, 0, 0), "unknown is no opinion");
}

/// The floor on `connection` as the relay runs it: what it leaves is written once the call has its
/// answer.
fn decided(connection: &Connection, action: GuardAction, allowed: bool) {
    let providers = [provider()];
    let (_, after) = floored(&Floor {
        connection,
        providers: &providers,
        managed: Some(&ManagedProviderSettings::none()),
        origin: SITE,
        scripts: &[],
        now_ms: NOW,
        current: current(action),
        noise: None,
    });
    after.write(connection, allowed);
}

#[test]
fn a_stop_the_user_already_approved_is_no_comparison() {
    use crate::provider_integration_compared::provider_comparison;
    let connection = connected(V::Danger);
    set_level(&connection, Level::Observe);
    let compared = || {
        let found = provider_comparison(&connection, SHIELD, Cap::OriginReputation).unwrap();
        (found.compared, found.agreed, found.provider_only)
    };
    decided(&connection, GuardAction::Review, true);
    assert_eq!(compared(), (0, 0, 0));
    decided(&connection, GuardAction::Review, false);
    assert_eq!(compared(), (1, 1, 0));
}

#[test]
fn a_stop_after_the_floor_is_guards_own_stop() {
    use crate::provider_integration_compared::provider_comparison;
    let connection = connected(V::Danger);
    set_level(&connection, Level::Observe);
    let providers = [provider()];
    let (_, mut after) = floored(&Floor {
        connection: &connection,
        providers: &providers,
        managed: Some(&ManagedProviderSettings::none()),
        origin: SITE,
        scripts: &[],
        now_ms: NOW,
        current: current(GuardAction::Allow),
        noise: None,
    });
    after.stopped_later();
    after.write(&connection, false);
    let found = provider_comparison(&connection, SHIELD, Cap::OriginReputation).unwrap();
    assert_eq!(
        (found.compared, found.agreed, found.provider_only),
        (1, 1, 0)
    );
}

#[test]
fn a_read_only_connection_still_gets_its_comparisons_and_lookups_written() {
    use crate::provider_integration_compared::provider_comparison;
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("guard.db");
    let seeded = connected(V::Danger);
    set_level(&seeded, Level::Observe);
    seeded
        .execute("vacuum into ?1", [path.to_str().unwrap()])
        .unwrap();
    let reader =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    decided(&reader, GuardAction::Allow, true);
    let found = provider_comparison(&reader, SHIELD, Cap::OriginReputation).unwrap();
    assert_eq!((found.compared, found.provider_only), (1, 1));

    let providers = [provider()];
    let (_, after) = floored(&Floor {
        connection: &reader,
        providers: &providers,
        managed: Some(&ManagedProviderSettings::none()),
        origin: "https://unseen.example.com",
        scripts: &[],
        now_ms: NOW,
        current: current(GuardAction::Allow),
        noise: None,
    });
    after.write(&reader, true);
    let queued: i64 = reader
        .query_row("select count(*) from pending_provider_lookups", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(queued, 1);
}
