//! The rung and the next step in `hol-guard sandbox status`.

use guard_command::contained_entry;
use guard_command::enforcement_mode::{ModeLabel, SelfCheck};

use super::Host;

/// The rung this harness stands on (ADR 0034). Rung 1 is "on by command" with
/// the box self-check passed on this host: every piece being on is not enough,
/// so a harness whose check has not run, or has failed, stays at rung 0. The
/// floor evidence for that build is held in CI, not read here.
pub(super) fn rung(
    harness: &str,
    entry: bool,
    broker_on: bool,
    host: &Host,
    self_check: SelfCheck,
    label: Option<&ModeLabel>,
) -> u8 {
    if label.is_some_and(|label| label.mode == guard_contracts::EnforcementMode::Enforced) {
        return 4;
    }
    if entry && host.box_available && contained_entry::on_by_default(harness) {
        return 3;
    }
    u8::from(entry && broker_on && host.box_available && self_check == SelfCheck::Passed)
}

/// The single thing that stops the next rung.
pub(super) fn next_step(
    harness: &str,
    entry: bool,
    broker_on: bool,
    host: &Host,
    self_check: SelfCheck,
    rung: u8,
) -> String {
    if !host.box_available {
        return match host.outage {
            Some(outage) => format!(
                "the workspace sandbox does not run on this host: {}",
                outage.sentence
            ),
            None => {
                "the workspace sandbox does not run on this host; nothing here turns it on".into()
            }
        };
    }
    if !entry || !broker_on {
        return format!("run: hol-guard sandbox on --harness {harness}");
    }
    match self_check {
        SelfCheck::Failed => format!(
            "the box self-check failed on this host; run: hol-guard sandbox off --harness {harness}"
        ),
        SelfCheck::Unrun => {
            "the box self-check has not run, so this stays at rung 0 until it passes: it runs on \
the first brokered command of the next session for this harness, so run one command there, \
then read this report again"
                .into()
        }
        SelfCheck::Passed if rung < 3 => {
            "the pair is on neither the default list nor the enforced list: moving it up is a \
release decision that needs the rung evidence in ADR 0034"
                .into()
        }
        SelfCheck::Passed => "nothing: every piece is on and the box self-check passed".into(),
    }
}
