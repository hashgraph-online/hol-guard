//! BPN-T100: the shadow stage counts agreement with Guard and holds a capability at `observe`.

use guard_contracts::{
    ProviderCapabilityV1 as Cap, ProviderConnectionStateV1 as State, ProviderEffectLevelV1 as Level,
};

use super::*;
use crate::provider_integration_purge::forget_all_providers;
use crate::provider_integration_store::{
    capability_settings, ensure_provider_integration_schema, forget_provider, put_connection,
    ProviderConnection,
};

const SHIELD: &str = "provider.exampleshield";
const OTHER: &str = "provider.otherwatch";
const NOW: u64 = 1_800_000_000_000;

fn store() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    ensure_provider_integration_schema(&connection).unwrap();
    for provider_id in [SHIELD, OTHER] {
        put_connection(
            &connection,
            &ProviderConnection {
                provider_id: provider_id.to_owned(),
                manifest_digest: format!("{:064x}", 7),
                state: State::Connected,
                opt_in_facts: Vec::new(),
                connected_at_ms: 1_000,
                updated_at_ms: 1_000,
                last_verified_at_ms: Some(1_000),
            },
        )
        .unwrap();
    }
    connection
}

fn answer(subject: u64, revision: u64, warned: bool, guard_stopped: bool) -> ComparedAnswer {
    ComparedAnswer {
        provider_id: SHIELD.to_owned(),
        capability: Cap::OriginReputation,
        subject_digest: format!("{subject:064x}"),
        revision,
        warned,
        guard_stopped,
    }
}

fn add(connection: &Connection, answer: &ComparedAnswer) -> bool {
    record_compared_answer(connection, answer, NOW).unwrap()
}

fn counts(connection: &Connection, provider_id: &str) -> (u64, u64, u64, u64) {
    let found = provider_comparison(connection, provider_id, Cap::OriginReputation).unwrap();
    assert_eq!(found.needed, COMPARED_ANSWERS_NEEDED);
    (
        found.compared,
        found.agreed,
        found.provider_only,
        found.guard_only,
    )
}

#[test]
fn answers_are_counted_once_per_subject_beside_guards_own_decision() {
    let connection = store();
    assert_eq!(counts(&connection, SHIELD), (0, 0, 0, 0));
    assert!(add(&connection, &answer(1, 1, true, true)));
    assert!(add(&connection, &answer(2, 1, false, false)));
    assert!(add(&connection, &answer(3, 1, true, false)));
    assert!(add(&connection, &answer(4, 1, false, true)));
    assert!(!add(&connection, &answer(1, 1, true, true)), "same answer");
    assert_eq!(counts(&connection, SHIELD), (4, 2, 1, 1));
    assert_eq!(counts(&connection, OTHER), (0, 0, 0, 0));

    assert!(add(&connection, &answer(3, 2, false, false)), "a later one");
    assert!(!add(&connection, &answer(3, 1, true, false)), "an old one");
    assert_eq!(counts(&connection, SHIELD), (4, 3, 0, 1));
}

#[test]
fn a_malformed_comparison_is_refused() {
    let connection = store();
    let mut named = answer(1, 1, true, true);
    named.subject_digest = "https://shop.example.test".to_owned();
    assert!(record_compared_answer(&connection, &named, NOW).is_err());
    assert!(record_compared_answer(&connection, &answer(1, 0, true, true), NOW).is_err());
    assert_eq!(counts(&connection, SHIELD), (0, 0, 0, 0));
}

#[test]
fn the_shadow_stage_ends_only_after_enough_subjects() {
    let connection = store();
    let setting = |effect_level, require_fresh| CapabilitySetting {
        effect_level,
        require_fresh,
    };
    let change = |current, requested| {
        still_comparing(
            &connection,
            SHIELD,
            Cap::OriginReputation,
            current,
            requested,
        )
        .unwrap()
    };
    let observing = setting(Level::Observe, false);
    let held = |level| change(observing, setting(level, false));
    assert!(!held(Level::Enforce), "an older connection has no trial");

    start_shadow_stage(&connection, SHIELD).unwrap();
    let settings = capability_settings(&connection, SHIELD).unwrap();
    for capability in Cap::ALL {
        assert_eq!(settings[&capability].effect_level, Level::Observe);
    }
    for subject in 1..COMPARED_ANSWERS_NEEDED {
        add(&connection, &answer(subject, 1, false, false));
        add(&connection, &answer(subject, 2, false, false));
        assert!(held(Level::Tighten) && held(Level::Enforce), "{subject}");
    }
    assert!(!held(Level::Observe), "staying is always allowed");
    assert!(
        change(observing, setting(Level::Observe, true)),
        "a fresh check asks too"
    );
    let managed = setting(Level::Tighten, true);
    assert!(!change(managed, managed), "a level that already applies");
    assert!(change(managed, setting(Level::Enforce, true)));
    add(
        &connection,
        &answer(COMPARED_ANSWERS_NEEDED, 1, true, false),
    );
    assert!(!held(Level::Tighten) && !held(Level::Enforce));
}

#[test]
fn only_a_compared_capability_has_a_trial_and_it_ends_for_good() {
    let connection = store();
    let trial = |capability| in_trial(&connection, SHIELD, capability).unwrap();
    start_shadow_stage(&connection, SHIELD).unwrap();
    for capability in Cap::ALL {
        assert_eq!(
            trial(capability),
            COMPARED_CAPABILITIES.contains(&capability),
            "{capability:?}"
        );
    }
    end_trial(&connection, SHIELD, Cap::OriginReputation).unwrap();
    assert!(!trial(Cap::OriginReputation) && trial(Cap::ScriptIntegrity));
    forget_provider(&connection, SHIELD).unwrap();
    assert!(!trial(Cap::ScriptIntegrity));
}

#[test]
fn an_answer_that_lands_after_disconnect_is_not_kept() {
    let connection = store();
    assert!(add(&connection, &answer(1, 1, true, true)));
    forget_provider(&connection, SHIELD).unwrap();
    assert!(!add(&connection, &answer(1, 1, true, true)));
    assert_eq!(counts(&connection, SHIELD).0, 0);
}

#[test]
fn the_oldest_rows_go_first_and_disconnect_and_purge_drop_them() {
    let connection = store();
    let limit = u64::try_from(MAX_COMPARED_PER_PROVIDER).unwrap();
    for subject in 0..limit + 3 {
        record_compared_answer(&connection, &answer(subject, 1, true, true), NOW + subject)
            .unwrap();
    }
    assert_eq!(counts(&connection, SHIELD).0, limit);
    assert!(!add(&connection, &answer(limit, 1, true, true)), "kept");
    assert!(add(&connection, &answer(0, 1, true, true)), "was dropped");

    let mut other = answer(1, 1, true, true);
    other.provider_id = OTHER.to_owned();
    assert!(add(&connection, &other));
    forget_provider(&connection, SHIELD).unwrap();
    assert_eq!(counts(&connection, SHIELD).0, 0);
    assert_eq!(counts(&connection, OTHER).0, 1);
    forget_all_providers(&connection).unwrap();
    assert_eq!(counts(&connection, OTHER).0, 0);
}
