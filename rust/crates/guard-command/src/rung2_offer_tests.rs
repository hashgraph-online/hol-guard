use super::*;
use guard_contracts::{EnforcementMode, HarnessPlatform};

fn label(reasons: Vec<&'static str>) -> ModeLabel {
    ModeLabel {
        harness: "claude-code".to_owned(),
        platform: HarnessPlatform::Macos,
        mode: EnforcementMode::Advisory,
        reasons,
    }
}

#[test]
fn no_offer_is_made_while_the_measurement_is_missed() {
    assert!(offer(
        &label(vec!["pair_not_qualified"]),
        true,
        RUNG1_MEASUREMENT_MET
    )
    .is_none());
}

#[test]
fn an_alpha_build_with_a_met_measurement_and_only_qualification_missing_gets_the_offer() {
    let made = offer(&label(vec!["pair_not_qualified"]), true, true).expect("offer");
    assert_eq!(made.harness, "claude-code");
    assert!(made.text.contains("in its sandbox instead of asking"));
    assert!(made
        .text
        .contains("sandbox entry off --harness claude-code"));
}

#[test]
fn a_stable_build_never_gets_the_offer() {
    assert!(offer(&label(vec!["pair_not_qualified"]), false, true).is_none());
}

#[test]
fn any_other_standing_reason_holds_the_offer_back() {
    for reasons in [
        vec![],
        vec!["box_unavailable", "pair_not_qualified"],
        vec!["box_self_check_unrun", "pair_not_qualified"],
        vec![
            crate::enforcement_mode::HOOK_FAILS_OPEN_REASON,
            "pair_not_qualified",
        ],
    ] {
        assert!(offer(&label(reasons), true, true).is_none());
    }
}
