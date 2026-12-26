//! How a boxed list ends without its changes: what the agent reads, and the
//! failed contained run Guard records.
use crate::hook_evidence_writer_op::contained_failure::record_refusal;
use guard_command::restricted_command::RestrictedPytestError;
use serde_json::{json, Value};
use std::path::Path;

pub(super) const UNAVAILABLE: &str = "workspace_box_unavailable";
pub(super) const NOT_APPLIED: &str = "workspace_box_not_applied";
pub(super) const REFUSED: i32 = 126;
/// Added when the next hook will review the command.
pub(super) const ASK_AGAIN: &str =
    "Run the same command again and HOL Guard will ask you about it.";

/// Why a boxed list ended without its changes, as it is printed.
#[derive(Debug)]
pub(crate) struct Refusal {
    pub(super) reason: String,
    pub(super) message: String,
    /// Whether the folder, and not this list, is why nothing was started.
    pub(super) folder: bool,
    /// Whether the next try is asked about: nothing was started, or the
    /// sandbox can never finish the command.
    pub(super) again: bool,
}

impl Refusal {
    /// Say that the next try is reviewed, when a note makes sure of it.
    pub(super) fn noted(mut self, noted: bool) -> Self {
        if noted {
            self.message = format!("{} {ASK_AGAIN}", self.message);
        }
        self
    }
}

impl From<RestrictedPytestError> for Refusal {
    fn from(error: RestrictedPytestError) -> Self {
        let withheld = error
            .message
            .ends_with(guard_contained_process::WITHHELD_LEFT);
        let message = if withheld {
            guard_contained_process::WITHHELD_LEFT.to_owned()
        } else {
            error.message
        };
        failed(&message)
    }
}

/// A list that stopped before its changes were copied back.
pub(super) fn failed(message: &str) -> Refusal {
    let message = message.trim_end_matches('.');
    Refusal {
        reason: NOT_APPLIED.to_owned(),
        message: format!("{message}. None of its changes were applied to the workspace."),
        folder: false,
        again: false,
    }
}

/// A list that was not started.
pub(super) fn unavailable(message: &str) -> Refusal {
    Refusal {
        reason: UNAVAILABLE.to_owned(),
        message: format!("{message} The command did not run."),
        folder: false,
        again: true,
    }
}

/// Records the refusal as a failed contained run. The sink sees only an exit
/// status, which a program of the list could have ended with as well.
pub(super) fn record(input: &Value, refusal: &Refusal) -> &'static str {
    let field = |name: &str| input[name].as_str().unwrap_or_default();
    let payload = json!({
        "tool_name": "Bash",
        "tool_input": { "command": field("text") },
        "cwd": field("workspace"),
    });
    record_refusal(
        Path::new(field("guard_home")),
        super::COMMAND,
        [
            field("harness"),
            crate::windows_workspace::PROFILE,
            &refusal.reason,
        ],
        REFUSED,
        &refusal.message,
        payload.as_object().cloned().unwrap_or_default(),
    )
}
