//! The one resolver for a harness and platform pair's mode (ADR 0023, GSB-T172).
//!
//! Every surface that shows protection state (the CLI, the health report and
//! through it Desktop) takes the mode from here, so two surfaces never
//! disagree about a pair. The mode comes from verified state, never from
//! configuration alone, and any doubt is `advisory` (S9):
//!
//! - `enforced` needs a built-in profile for the harness that lists the
//!   platform and a direct delivery route, a box on the platform, a box
//!   self-check that passed, a known switch for the harness's own sandbox
//!   when it has one, a hook that cannot fail open without the shell shim or
//!   the session envelope in force (GSR-T075), and a conformance result for
//!   the pair ([`ENFORCED_PAIRS`]). Contained entry's default-on list is separate:
//!   a pair on by default is not enforced until it is listed here too.
//! - `harness-contained` needs Guard's box to be unavailable and the
//!   harness's own sandbox to be in force and verified.
//! - everything else is `advisory`.
//!
//! The answer carries every reason the pair is not enforced, as stable
//! codes, so a person can see what is missing rather than only the verdict.

use guard_contracts::{EnforcementMode, HarnessPlatform};
use serde::Serialize;

use crate::{harness_delivery, harness_profile_set};

/// The reason code for a harness whose hook fails open and that has neither
/// the shell shim nor the session envelope in force (GSR-T075, S7).
pub const HOOK_FAILS_OPEN_REASON: &str = "hook_fails_open_without_shim_or_envelope";

/// Pairs whose conformance run passed (GSB-T171). A pair moves to enforced
/// only after its escape suite passes, its compatibility corpus meets the
/// box-induced failure target and its Gauntlet lane runs under effect
/// enforcement (ADR 0023, rule 6). The live-coverage gaps the Gauntlet
/// README names (GSB-T176) are still open for every pair, so none is listed.
///
/// This list is not contained entry's default-on list
/// (`contained_entry::DEFAULT_ON_PAIRS`): turning contained entry on by
/// default for a pair leaves its label where this list puts it (GSR-T019).
pub const ENFORCED_PAIRS: [(&str, HarnessPlatform); 0] = [];

/// What the box self-check last said for the harness on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SelfCheck {
    Passed,
    Failed,
    /// No check has run, or its record could not be read.
    Unrun,
}

/// The verified state the resolver reads. Nothing here is a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModeEvidence {
    pub platform: HarnessPlatform,
    /// Whether Guard's workspace box can start on this host.
    pub box_available: bool,
    pub self_check: SelfCheck,
    /// Whether the harness's own sandbox was observed in force. Guard has no
    /// probe for it yet, so every caller passes `false`.
    pub harness_sandbox_verified: bool,
    /// Whether the session envelope is in force around the harness. No
    /// caller can observe one yet, so every caller passes `false`.
    pub envelope_in_force: bool,
}

/// One pair's mode and every reason it is not enforced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModeLabel {
    pub harness: String,
    pub platform: HarnessPlatform,
    pub mode: EnforcementMode,
    pub reasons: Vec<&'static str>,
}

/// The platform this build runs on, if Guard supports it.
#[must_use]
pub fn current_platform() -> Option<HarnessPlatform> {
    if cfg!(target_os = "macos") {
        Some(HarnessPlatform::Macos)
    } else if cfg!(target_os = "linux") {
        Some(HarnessPlatform::Linux)
    } else if cfg!(windows) {
        Some(HarnessPlatform::Windows)
    } else {
        None
    }
}

/// Whether Guard has a workspace-write box on `platform` that the `enforced`
/// label may rest on. The Windows box runs commands but starts no shell and has
/// no broker route, so the label stays out of reach there (GSB-T203).
#[must_use]
pub fn platform_has_box(platform: HarnessPlatform) -> bool {
    matches!(platform, HarnessPlatform::Macos | HarnessPlatform::Linux)
}

/// The mode for `harness` on the host `evidence` describes.
#[must_use]
pub fn resolve(harness: &str, evidence: ModeEvidence) -> ModeLabel {
    resolve_against(harness, evidence, &ENFORCED_PAIRS)
}

/// [`resolve`] against a given list of qualified pairs.
pub(crate) fn resolve_against(
    harness: &str,
    evidence: ModeEvidence,
    qualified_pairs: &[(&str, HarnessPlatform)],
) -> ModeLabel {
    let profile = harness_profile_set::profile(harness);
    let mut reasons = Vec::new();
    match profile {
        None => reasons.push("no_harness_profile"),
        Some(profile) => {
            if !profile.platforms.contains(&evidence.platform) {
                reasons.push("platform_not_in_profile");
            }
            if !profile.has_direct_delivery() {
                reasons.push("no_direct_delivery");
            }
            if profile.own_sandbox.present && profile.own_sandbox.disable_when_guard_boxed.is_none()
            {
                reasons.push("harness_sandbox_switch_unknown");
            }
            // An `unknown` hook failure mode counts as fail-open.
            let shim = harness_delivery::shim_selection(harness).is_some();
            if profile.hook_failure_or_unknown().any_fail_open()
                && !shim
                && !evidence.envelope_in_force
            {
                reasons.push(HOOK_FAILS_OPEN_REASON);
            }
        }
    }
    let boxed = platform_has_box(evidence.platform) && evidence.box_available;
    if !boxed {
        reasons.push("box_unavailable");
    }
    match evidence.self_check {
        SelfCheck::Passed => {}
        SelfCheck::Failed => reasons.push("box_self_check_failed"),
        SelfCheck::Unrun => reasons.push("box_self_check_unrun"),
    }
    let qualified = qualified_pairs
        .iter()
        .any(|(name, platform)| *name == harness && *platform == evidence.platform);
    if !qualified {
        reasons.push("pair_not_qualified");
    }
    let harness_contained = !boxed
        && evidence.harness_sandbox_verified
        && profile.is_some_and(|profile| profile.own_sandbox.present);
    let mode = if reasons.is_empty() {
        EnforcementMode::Enforced
    } else if harness_contained {
        EnforcementMode::HarnessContained
    } else {
        EnforcementMode::Advisory
    };
    ModeLabel {
        harness: harness.to_owned(),
        platform: evidence.platform,
        mode,
        reasons,
    }
}

/// The one line the mode report prints when the hook-failure cap holds the
/// pair back from the Offered rung (GSR-T075), or `None` when it does not.
#[must_use]
pub fn rung_cap_line(label: &ModeLabel) -> Option<String> {
    label.reasons.contains(&HOOK_FAILS_OPEN_REASON).then(|| {
        format!(
            "{}: held below the Offered rung because the hook fails open when it fails and neither the shell shim nor the session envelope is in force.",
            label.harness
        )
    })
}

/// The words a person reads for `mode`.
#[must_use]
pub fn mode_text(mode: EnforcementMode) -> &'static str {
    match mode {
        EnforcementMode::Enforced => "enforced",
        EnforcementMode::HarnessContained => "harness-contained",
        EnforcementMode::Advisory => "advisory",
    }
}

#[cfg(test)]
#[path = "enforcement_mode_tests.rs"]
mod tests;
