//! The effect level as a protected setting (BP-T175).
//!
//! A capability nobody has set is `tighten`. Each of `observe`, `tighten` and `enforce` is applied
//! only through a preview and its one-use proof, and an unlocked managed floor refuses a lower local
//! level while still allowing a higher one.

use super::*;

const LEVELS: [(&str, Level); 3] = [
    ("observe", Level::Observe),
    ("tighten", Level::Tighten),
    ("enforce", Level::Enforce),
];

fn change(effect: &str) -> Value {
    json!({
        "settings": [{"capability": "browser.origin-reputation", "effect": effect,
                      "require_fresh_check": false, "quieted_reason_codes": []}],
        "enabled_opt_in_facts": [],
    })
}

fn preview(fixture: &mut Fixture, change: &Value) -> RouteAnswer {
    fixture.call("POST", &path("/settings/preview"), change.clone())
}

fn apply(fixture: &mut Fixture, change: &Value) -> RouteAnswer {
    let previewed = preview(fixture, change);
    assert_eq!(previewed.status, 200, "{}", previewed.body);
    let proof = previewed.body["challenge"].as_str().unwrap().to_owned();
    fixture.call("POST", &path("/settings"), with_proof(change, &proof))
}

fn floor(effect: &str) -> ManagedProviderSettings {
    let mut settings = Map::new();
    settings.insert(
        "provider_integrations".to_owned(),
        json!([{"provider_id": SHIELD, "capability": "browser.origin-reputation", "effect": effect}]),
    );
    ManagedProviderSettings::from_settings(&settings, false).unwrap()
}

#[test]
fn an_unset_capability_is_tighten() {
    let fixture = Fixture::connected();
    assert_eq!(
        stored_setting(&fixture),
        Some(CapabilitySetting {
            effect_level: Level::Tighten,
            require_fresh: false,
        })
    );
}

#[test]
fn each_effect_level_applies_through_the_protected_route() {
    for (effect, level) in LEVELS {
        let mut fixture = Fixture::connected();
        let applied = apply(&mut fixture, &change(effect));
        assert_eq!(applied.status, 200, "{effect}: {}", applied.body);
        assert_eq!(
            stored_setting(&fixture),
            Some(CapabilitySetting {
                effect_level: level,
                require_fresh: false,
            }),
            "{effect}"
        );
    }
}

#[test]
fn a_level_without_its_proof_changes_nothing() {
    for (effect, _) in LEVELS {
        let mut fixture = Fixture::connected();
        let answer = fixture.call("POST", &path("/settings"), change(effect));
        assert_ne!(answer.status, 200, "{effect}");
        assert_eq!(stored_setting(&fixture), UNCHANGED, "{effect}");
    }
}

#[test]
fn an_unlocked_managed_floor_refuses_a_lower_local_level_only() {
    let mut fixture = Fixture::connected();
    fixture.managed = floor("tighten");
    let lower = preview(&mut fixture, &change("observe"));
    assert_eq!((lower.status, code(&lower)), (409, SETTING_MANAGED));
    assert_eq!(
        fixture.ledger.pending(),
        0,
        "a refused preview issues no proof"
    );

    for (effect, level) in [("tighten", Level::Tighten), ("enforce", Level::Enforce)] {
        let applied = apply(&mut fixture, &change(effect));
        assert_eq!(applied.status, 200, "{effect}: {}", applied.body);
        assert_eq!(stored_setting(&fixture).unwrap().effect_level, level);
    }

    let mut fixture = Fixture::connected();
    fixture.managed = floor("enforce");
    for effect in ["observe", "tighten"] {
        let answer = preview(&mut fixture, &change(effect));
        assert_eq!(
            (answer.status, code(&answer)),
            (409, SETTING_MANAGED),
            "{effect}"
        );
    }
    assert_eq!(stored_setting(&fixture), UNCHANGED);
}

#[test]
fn a_capability_in_its_trial_leaves_observe_only_after_enough_answers() {
    use crate::provider_integration_compared::{
        record_compared_answer, start_shadow_stage, ComparedAnswer, COMPARED_ANSWERS_NEEDED,
    };
    let mut fixture = Fixture::connected();
    start_shadow_stage(&fixture.connection, SHIELD).unwrap();
    for subject in 1..=COMPARED_ANSWERS_NEEDED {
        for effect in ["tighten", "enforce"] {
            let refused = preview(&mut fixture, &change(effect));
            assert_eq!((refused.status, code(&refused)), (409, STILL_COMPARING));
        }
        let answer = ComparedAnswer {
            provider_id: SHIELD.to_owned(),
            capability: Cap::OriginReputation,
            subject_digest: format!("{subject:064x}"),
            revision: 1,
            warned: subject == 1,
            guard_stopped: false,
        };
        assert!(record_compared_answer(&fixture.connection, &answer, 1_000).unwrap());
    }
    let detail = fixture.call("GET", &path(""), Value::Null);
    let rows = detail.body["comparisons"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "only what Guard compares: {}", detail.body);
    let comparison = &detail.body["comparisons"][0];
    assert_eq!(comparison["compared"], 20, "{}", detail.body);
    assert_eq!(comparison["agreed"], 19);
    assert_eq!(comparison["provider_only"], 1);

    let applied = apply(&mut fixture, &change("tighten"));
    assert_eq!(applied.status, 200, "{}", applied.body);
    let detail = fixture.call("GET", &path(""), Value::Null);
    assert!(
        detail.body["comparisons"].as_array().is_none_or(|rows| rows
            .iter()
            .all(|row| row["capability"] != "browser.origin-reputation")),
        "its trial is over: {}",
        detail.body
    );

    // Turning it down is no new trial, so it goes back up at once.
    for effect in ["observe", "enforce"] {
        let applied = apply(&mut fixture, &change(effect));
        assert_eq!(applied.status, 200, "{effect}: {}", applied.body);
    }
}

fn with_fresh_check(effect: &str) -> Value {
    let mut change = change(effect);
    change["settings"][0]["require_fresh_check"] = json!(true);
    change
}

#[test]
fn a_fresh_check_is_a_way_to_ask_during_the_trial() {
    let mut fixture = Fixture::connected();
    crate::provider_integration_compared::start_shadow_stage(&fixture.connection, SHIELD).unwrap();
    let refused = preview(&mut fixture, &with_fresh_check("observe"));
    assert_eq!((refused.status, code(&refused)), (409, STILL_COMPARING));
}

#[test]
fn a_level_managed_policy_already_set_saves_during_the_trial_and_is_not_stored() {
    let mut fixture = Fixture::connected();
    crate::provider_integration_compared::start_shadow_stage(&fixture.connection, SHIELD).unwrap();
    fixture.managed = floor("tighten");
    let applied = apply(&mut fixture, &change("tighten"));
    assert_eq!(applied.status, 200, "{}", applied.body);
    assert_eq!(
        stored_setting(&fixture).unwrap().effect_level,
        Level::Observe,
        "the trial goes on once the policy goes"
    );
    let refused = preview(&mut fixture, &change("enforce"));
    assert_eq!((refused.status, code(&refused)), (409, STILL_COMPARING));
}
