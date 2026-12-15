//! How a contained call reaches Guard's box on each harness (ADR 0027).
//!
//! One table answers it for every reader: the containment receipt renderer,
//! which builds a receipt only for a harness that can act on it, and the
//! friction report, which counts the re-issue round trips Guard causes.
//!
//! A harness whose call the hook rewrites into the box, or whose Guard
//! extension runs the receipt in place, never needs the agent to issue the
//! call again. Every other harness receives the receipt as a deny the agent
//! has to work around. That receipt-and-re-issue route is the fallback:
//! it costs a round trip and cannot carry an enforcement claim on its own.

use guard_contracts::HarnessDelivery;

/// Harnesses whose hook answer, or the bridge in front of it, replaces the
/// call with its contained form.
pub const HOOK_REWRITE: [&str; 7] = [
    "claude-code",
    "codex",
    "cursor",
    "grok",
    "opencode",
    "qoder",
    "zcode",
];

/// Harnesses whose Guard extension runs a containment receipt in place of
/// the call, so the agent never sees the deny.
pub const RECEIPT_RUN_IN_PLACE: [&str; 2] = ["omp", "pi"];

/// How a contained call reaches the box on `harness`, given its canonical
/// name. Anything Guard has not proven a direct route for is the fallback.
#[must_use]
pub fn delivery(harness: &str) -> HarnessDelivery {
    if HOOK_REWRITE.contains(&harness) || RECEIPT_RUN_IN_PLACE.contains(&harness) {
        HarnessDelivery::HookRewrite
    } else {
        HarnessDelivery::ReceiptReissue
    }
}

/// Whether a containment receipt rendered for `harness` is acted on without
/// the agent: rewritten into the box, or run in place by the extension.
#[must_use]
pub fn receipt_runs_without_reissue(harness: &str) -> bool {
    RECEIPT_RUN_IN_PLACE.contains(&harness)
}

/// The label a report prints for `harness`'s delivery. The receipt route is
/// always named as the fallback it is.
#[must_use]
pub fn label(harness: &str) -> &'static str {
    match delivery(harness) {
        HarnessDelivery::SessionEnvelope => "session-envelope",
        HarnessDelivery::ShellInterposition => "shell-interposition",
        HarnessDelivery::HookRewrite if RECEIPT_RUN_IN_PLACE.contains(&harness) => {
            "extension-runs-receipt"
        }
        HarnessDelivery::HookRewrite => "hook-rewrite",
        HarnessDelivery::ReceiptReissue => "receipt-reissue-fallback",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_harness_without_a_proven_route_is_labelled_the_fallback() {
        for harness in HOOK_REWRITE {
            assert_eq!(delivery(harness), HarnessDelivery::HookRewrite, "{harness}");
            assert_eq!(label(harness), "hook-rewrite", "{harness}");
            assert!(!receipt_runs_without_reissue(harness), "{harness}");
        }
        for harness in RECEIPT_RUN_IN_PLACE {
            assert_eq!(delivery(harness), HarnessDelivery::HookRewrite, "{harness}");
            assert_eq!(label(harness), "extension-runs-receipt", "{harness}");
            assert!(receipt_runs_without_reissue(harness), "{harness}");
        }
        for harness in ["gemini", "copilot", "harness-unknown", ""] {
            assert_eq!(
                delivery(harness),
                HarnessDelivery::ReceiptReissue,
                "{harness}"
            );
            assert_eq!(label(harness), "receipt-reissue-fallback", "{harness}");
            assert!(!receipt_runs_without_reissue(harness), "{harness}");
        }
    }
}
