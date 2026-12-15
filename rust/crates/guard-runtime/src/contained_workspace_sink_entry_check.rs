//! The second check a contained-entry launch takes before it runs.
//!
//! A command can reach the sandbox on a receipt whose check against the
//! user's command rules ran out of time. The sink then launches only when the
//! second receipt, taken just before launch, comes from a check that
//! finished. That first receipt had no finished evidence to pin, so the
//! finished second receipt is the one its evidence binds.

use serde_json::{Map, Value};

use super::Failure;

const UNFINISHED_MESSAGE: &str = "Guard could not finish checking this command against the command rules before it started, so it did not run. Run the same command again in a moment.";

fn unfinished(receipt: &Map<String, Value>) -> bool {
    receipt.get("reason").and_then(Value::as_str)
        == Some(guard_command::contained_entry::UNFINISHED_ENTRY_REASON)
}

/// A launch needs a check that finished: the first may have run out of time,
/// and the sandbox runs nothing the user's command rules were not checked on.
pub(super) fn finished(receipt: &Map<String, Value>) -> Result<(), Failure> {
    if unfinished(receipt) {
        return Err(Failure::invalid(UNFINISHED_MESSAGE));
    }
    Ok(())
}

/// Whether the command evidence changed between the first receipt and the
/// finished second one. A first receipt whose check ran out of time pinned
/// no finished evidence, so only a finished first receipt is compared.
pub(super) fn evidence_changed(first: &Map<String, Value>, second: &Map<String, Value>) -> bool {
    !unfinished(first)
        && second.get("command_binding_digest") != first.get("command_binding_digest")
}

#[cfg(test)]
#[path = "contained_workspace_sink_entry_check_tests.rs"]
mod tests;
