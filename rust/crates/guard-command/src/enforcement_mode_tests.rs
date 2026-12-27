use super::*;
use guard_contracts::{HookFailureBehavior, HookFailureV1};

fn evidence(platform: HarnessPlatform, self_check: SelfCheck) -> ModeEvidence {
    ModeEvidence {
        platform,
        box_available: true,
        self_check,
        harness_sandbox_verified: false,
        envelope_in_force: true,
    }
}

const QUALIFIED: [(&str, HarnessPlatform); 2] = [
    ("claude-code", HarnessPlatform::Macos),
    ("codex", HarnessPlatform::Windows),
];

#[test]
fn a_qualified_pair_with_a_passed_self_check_is_enforced() {
    let label = resolve_against(
        "claude-code",
        evidence(HarnessPlatform::Macos, SelfCheck::Passed),
        &QUALIFIED,
    );
    assert_eq!(label.mode, EnforcementMode::Enforced);
    assert!(label.reasons.is_empty());
}

#[test]
fn a_failed_or_unrun_self_check_is_never_enforced() {
    for (check, reason) in [
        (SelfCheck::Failed, "box_self_check_failed"),
        (SelfCheck::Unrun, "box_self_check_unrun"),
    ] {
        let label = resolve_against(
            "claude-code",
            evidence(HarnessPlatform::Macos, check),
            &QUALIFIED,
        );
        assert_eq!(label.mode, EnforcementMode::Advisory);
        assert_eq!(label.reasons, vec![reason]);
    }
}

#[test]
fn a_failed_self_check_with_a_verified_harness_sandbox_is_still_not_enforced() {
    let mut seen = evidence(HarnessPlatform::Macos, SelfCheck::Failed);
    seen.harness_sandbox_verified = true;
    let label = resolve_against("codex", seen, &[("codex", HarnessPlatform::Macos)]);
    assert_ne!(label.mode, EnforcementMode::Enforced);
}

#[test]
fn no_pair_is_enforced_while_none_is_qualified() {
    for harness in harness_profile_set::harnesses() {
        for platform in [
            HarnessPlatform::Macos,
            HarnessPlatform::Linux,
            HarnessPlatform::Windows,
        ] {
            let label = resolve(harness, evidence(platform, SelfCheck::Passed));
            assert_eq!(label.mode, EnforcementMode::Advisory, "{harness}");
            assert!(label.reasons.contains(&"pair_not_qualified"), "{harness}");
        }
    }
}

/// GSR-T019: a pair on contained entry's default-on list alone does not read
/// `enforced`. Only the enforced list moves the label.
#[test]
fn a_default_on_pair_is_not_enforced_unless_the_enforced_list_names_it() {
    for (harness, platform) in crate::contained_entry::DEFAULT_ON_PAIRS {
        let enforced = ENFORCED_PAIRS
            .iter()
            .any(|(name, on)| *name == harness && *on == platform);
        if !enforced {
            let label = resolve(harness, evidence(platform, SelfCheck::Passed));
            assert_ne!(label.mode, EnforcementMode::Enforced, "{harness}");
            assert!(label.reasons.contains(&"pair_not_qualified"), "{harness}");
        }
    }
    let default_on = [("claude-code", HarnessPlatform::Macos)];
    let label = resolve_against(
        "claude-code",
        evidence(HarnessPlatform::Macos, SelfCheck::Passed),
        &[],
    );
    assert!(crate::contained_entry::qualified_on(
        "claude-code",
        HarnessPlatform::Macos,
        &default_on
    ));
    assert_eq!(label.mode, EnforcementMode::Advisory);
    assert_eq!(label.reasons, vec!["pair_not_qualified"]);
}

#[test]
fn a_harness_without_a_profile_is_advisory() {
    let label = resolve_against(
        "gemini",
        evidence(HarnessPlatform::Macos, SelfCheck::Passed),
        &[("gemini", HarnessPlatform::Macos)],
    );
    assert_eq!(label.mode, EnforcementMode::Advisory);
    assert_eq!(label.reasons, vec!["no_harness_profile"]);
}

#[test]
fn windows_has_no_box_so_even_a_listed_pair_is_not_enforced() {
    let label = resolve_against(
        "codex",
        evidence(HarnessPlatform::Windows, SelfCheck::Passed),
        &QUALIFIED,
    );
    assert_eq!(label.mode, EnforcementMode::Advisory);
    assert_eq!(label.reasons, vec!["box_unavailable"]);
}

#[test]
fn a_platform_the_profile_does_not_list_is_not_enforced() {
    let label = resolve_against(
        "omp",
        evidence(HarnessPlatform::Windows, SelfCheck::Passed),
        &[("omp", HarnessPlatform::Windows)],
    );
    assert_eq!(label.mode, EnforcementMode::Advisory);
    assert!(label.reasons.contains(&"platform_not_in_profile"));
}

#[test]
fn without_a_box_a_verified_harness_sandbox_is_harness_contained() {
    let mut seen = evidence(HarnessPlatform::Windows, SelfCheck::Unrun);
    seen.harness_sandbox_verified = true;
    let label = resolve("codex", seen);
    assert_eq!(label.mode, EnforcementMode::HarnessContained);
    assert!(label.mode.keeps_text_review());
    seen.harness_sandbox_verified = false;
    assert_eq!(resolve("codex", seen).mode, EnforcementMode::Advisory);
}

#[test]
fn a_harness_with_no_sandbox_of_its_own_is_never_harness_contained() {
    let mut seen = evidence(HarnessPlatform::Linux, SelfCheck::Unrun);
    seen.box_available = false;
    seen.harness_sandbox_verified = true;
    assert_eq!(resolve("omp", seen).mode, EnforcementMode::Advisory);
}

#[test]
fn the_box_being_up_rules_out_harness_contained() {
    let mut seen = evidence(HarnessPlatform::Macos, SelfCheck::Failed);
    seen.harness_sandbox_verified = true;
    assert_eq!(resolve("codex", seen).mode, EnforcementMode::Advisory);
}

#[test]
fn the_text_names_each_mode() {
    assert_eq!(mode_text(EnforcementMode::Enforced), "enforced");
    assert_eq!(
        mode_text(EnforcementMode::HarnessContained),
        "harness-contained"
    );
    assert_eq!(mode_text(EnforcementMode::Advisory), "advisory");
}

fn without_envelope(platform: HarnessPlatform) -> ModeEvidence {
    ModeEvidence {
        envelope_in_force: false,
        ..evidence(platform, SelfCheck::Passed)
    }
}

#[test]
fn a_fail_open_hook_without_shim_or_envelope_caps_a_qualified_pair() {
    let label = resolve_against(
        "claude-code",
        without_envelope(HarnessPlatform::Macos),
        &QUALIFIED,
    );
    assert_eq!(label.mode, EnforcementMode::Advisory);
    assert_eq!(label.reasons, vec![HOOK_FAILS_OPEN_REASON]);
    let line = rung_cap_line(&label).expect("cap line");
    assert!(line.starts_with("claude-code: held below the Offered rung"));
    assert_eq!(line.lines().count(), 1);
}

#[test]
fn the_envelope_in_force_lifts_the_cap() {
    let label = resolve_against(
        "claude-code",
        evidence(HarnessPlatform::Macos, SelfCheck::Passed),
        &QUALIFIED,
    );
    assert_eq!(label.mode, EnforcementMode::Enforced);
    assert_eq!(rung_cap_line(&label), None);
}

#[test]
fn an_unknown_hook_failure_counts_as_fail_open_and_an_all_closed_record_does_not() {
    // Cursor records no measured hook failure, so every mode reads unknown.
    let cursor = harness_profile_set::profile("cursor").expect("cursor");
    assert!(cursor.hook_failure_or_unknown().any_fail_open());
    let label = resolve_against(
        "cursor",
        without_envelope(HarnessPlatform::Macos),
        &[("cursor", HarnessPlatform::Macos)],
    );
    assert!(label.reasons.contains(&HOOK_FAILS_OPEN_REASON));
    let closed = HookFailureV1 {
        timeout: HookFailureBehavior::FailClosed,
        crash: HookFailureBehavior::FailClosed,
        malformed: HookFailureBehavior::FailClosed,
        missing: HookFailureBehavior::FailClosed,
    };
    assert!(!closed.any_fail_open());
    let one_open = HookFailureV1 {
        malformed: HookFailureBehavior::Unknown,
        ..closed
    };
    assert!(one_open.any_fail_open());
}

#[test]
fn every_built_in_harness_is_capped_without_a_shim_or_envelope() {
    for harness in harness_profile_set::harnesses() {
        let label = resolve_against(
            harness,
            without_envelope(HarnessPlatform::Macos),
            &[(harness, HarnessPlatform::Macos)],
        );
        assert_ne!(label.mode, EnforcementMode::Enforced, "{harness}");
        assert!(label.reasons.contains(&HOOK_FAILS_OPEN_REASON), "{harness}");
    }
}

#[test]
fn a_harness_with_no_profile_gets_no_cap_line() {
    let label = resolve("harness-unknown", without_envelope(HarnessPlatform::Macos));
    assert!(!label.reasons.contains(&HOOK_FAILS_OPEN_REASON));
    assert_eq!(rung_cap_line(&label), None);
}

/// GSR-T076 (S9): the label follows the pieces in force, including when one
/// fails after the session started. Each piece that fails takes the label off
/// `enforced` and names itself as the one reason, and the label returns when
/// the piece does.
#[test]
fn the_label_follows_each_piece_that_fails_mid_session_and_comes_back_with_it() {
    let whole = evidence(HarnessPlatform::Macos, SelfCheck::Passed);
    let label = |seen: ModeEvidence| resolve_against("claude-code", seen, &QUALIFIED);
    assert_eq!(label(whole).mode, EnforcementMode::Enforced);

    let failures: [(ModeEvidence, &str); 3] = [
        (
            ModeEvidence {
                self_check: SelfCheck::Failed,
                ..whole
            },
            "box_self_check_failed",
        ),
        (
            ModeEvidence {
                box_available: false,
                ..whole
            },
            "box_unavailable",
        ),
        (
            ModeEvidence {
                envelope_in_force: false,
                ..whole
            },
            HOOK_FAILS_OPEN_REASON,
        ),
    ];
    for (broken, reason) in failures {
        let held = label(broken);
        assert_eq!(held.mode, EnforcementMode::Advisory, "{reason}");
        assert_eq!(held.reasons, vec![reason]);
        // The piece returns and the label returns with it, from the same inputs.
        assert_eq!(label(whole).mode, EnforcementMode::Enforced, "{reason}");
    }
}
