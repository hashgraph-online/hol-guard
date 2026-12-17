//! How a contained call reaches Guard's box on each harness (ADR 0028).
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
pub const HOOK_REWRITE: [&str; 8] = [
    "claude-code",
    "codex",
    "cursor",
    "devin",
    "grok",
    "opencode",
    "qoder",
    "zcode",
];

/// Harnesses whose Guard extension runs a containment receipt in place of
/// the call, so the agent never sees the deny.
pub const RECEIPT_RUN_IN_PLACE: [&str; 2] = ["omp", "pi"];

/// The switch a harness reads to choose its shell (ADR 0028).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellSwitch {
    /// A variable set through the `env` object of the harness's settings file.
    SettingsEnv(&'static str),
    /// A key in the harness's own settings.
    Setting(&'static str),
    /// A variable read from the environment the harness starts in.
    Environment(&'static str),
}

/// How Guard can choose the shell of one harness, from its profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellSelection {
    pub harness: &'static str,
    pub switch: ShellSwitch,
}

/// Harnesses that let Guard choose their shell, as the spike found them.
pub const SHELL_SELECTION: [ShellSelection; 3] = [
    ShellSelection {
        harness: "claude-code",
        switch: ShellSwitch::SettingsEnv("CLAUDE_CODE_SHELL"),
    },
    ShellSelection {
        harness: "omp",
        switch: ShellSwitch::Setting("shellPath"),
    },
    ShellSelection {
        harness: "grok",
        switch: ShellSwitch::Environment("GROK_SHELL"),
    },
];

/// The variable each harness sets in its shell's environment to the session
/// id its hooks receive, so the shim takes only a host receipt its own
/// session's hook issued. Claude Code was checked against a live session.
/// Oh My Pi's bash tool exports `PI_SESSION_ID` from the same session
/// manager call Guard's Oh My Pi extension reads for `session_id`. Grok's
/// bash tool exports `GROK_SESSION_ID`, checked equal to the session id its
/// hooks receive in a live session. A harness
/// with no entry gets no host receipt, and every call it makes through the
/// shim runs in the box.
pub const SHELL_SESSION_VARIABLE: [(&str, &str); 3] = [
    ("claude-code", "CLAUDE_CODE_SESSION_ID"),
    ("grok", "GROK_SESSION_ID"),
    ("omp", "PI_SESSION_ID"),
];

/// The variable naming the session in `harness`'s shell, if it sets one.
#[must_use]
pub fn shell_session_variable(harness: &str) -> Option<&'static str> {
    SHELL_SESSION_VARIABLE
        .iter()
        .find(|(name, _)| *name == harness)
        .map(|(_, variable)| *variable)
}

/// Harnesses whose open shim checks in ADR 0028 have passed. Install,
/// repair and uninstall link the shim only for these; every other harness
/// keeps its hook rewrite, and an install removes a shim left from before.
/// Claude Code waits on telling the person's own shell commands apart from
/// the agent's; Oh My Pi and Grok wait on their shell argument form.
pub const SHIM_CHECKS_PASSED: [&str; 0] = [];

/// The shell selection install wires for `harness`, or `None` while its
/// checks are open or it has no switch.
#[must_use]
pub fn shim_selection(harness: &str) -> Option<ShellSelection> {
    SHIM_CHECKS_PASSED
        .contains(&harness)
        .then(|| known_shell_selection(harness))
        .flatten()
}

/// The shell switch `harness` offers, whether or not its checks passed.
#[must_use]
pub fn known_shell_selection(harness: &str) -> Option<ShellSelection> {
    SHELL_SELECTION
        .iter()
        .copied()
        .find(|selection| selection.harness == harness)
}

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
    fn no_shim_is_selected_while_its_checks_are_open() {
        for selection in SHELL_SELECTION {
            assert_eq!(known_shell_selection(selection.harness), Some(selection));
            assert_eq!(
                shim_selection(selection.harness),
                None,
                "{}",
                selection.harness
            );
        }
        assert_eq!(known_shell_selection("codex"), None);
        assert_eq!(
            shell_session_variable("claude-code"),
            Some("CLAUDE_CODE_SESSION_ID")
        );
        assert_eq!(shell_session_variable("omp"), Some("PI_SESSION_ID"));
        assert_eq!(shell_session_variable("grok"), Some("GROK_SESSION_ID"));
        assert_eq!(shell_session_variable("codex"), None);
        assert_eq!(shim_selection("codex"), None);
    }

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
