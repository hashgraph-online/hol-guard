//! The rung 2 offer to alpha builds (GSR-T092).
//!
//! Rung 2 is an opt-in: on a pair that meets the evidence, commands Guard
//! cannot prove harmless run in Guard's sandbox instead of asking. Guard makes
//! the offer only when all of these hold, and says nothing otherwise:
//!
//! - the build is an alpha build;
//! - one week of rung 1 use met every row of the parent PRD's section 14
//!   ([`RUNG1_MEASUREMENT_MET`]);
//! - the pair is held back by nothing but the qualification list. The box runs,
//!   its self-check passed, the hook cannot fail open without the shell shim or
//!   the session envelope, and the profile is complete.
//!
//! The measurement of 2026-12-21 missed several rows
//! (`docs/guard/rung1-measurement-2026-12-21.md`), so no offer is made yet.

use crate::enforcement_mode::ModeLabel;

/// Whether the dated rung 1 measurement met every row. It did not, so rung 2
/// is not offered. Set it only with a newer measurement that meets each row.
pub const RUNG1_MEASUREMENT_MET: bool = false;

/// The standing reason that leaves a pair held back by qualification alone.
const QUALIFICATION_ONLY: &str = "pair_not_qualified";

/// What a person reads when Guard offers rung 2 for a harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rung2Offer {
    pub harness: String,
    pub text: String,
}

/// The offer for `label`, or `None` when any condition above fails.
#[must_use]
pub fn offer(label: &ModeLabel, alpha_build: bool, measurement_met: bool) -> Option<Rung2Offer> {
    let evidence_met = label.reasons.as_slice() == [QUALIFICATION_ONLY];
    (alpha_build && measurement_met && evidence_met).then(|| Rung2Offer {
        harness: label.harness.clone(),
        text: format!(
            "{harness}: Guard can run commands it cannot prove harmless in its sandbox instead of asking you. \
Commands it can prove harmless still run, and anything that would change the outside world is still held for you. \
This is an alpha opt-in. Turn it on with `hol-guard sandbox entry on --harness {harness}` and off with `hol-guard sandbox entry off --harness {harness}`.",
            harness = label.harness
        ),
    })
}

#[cfg(test)]
#[path = "rung2_offer_tests.rs"]
mod tests;
