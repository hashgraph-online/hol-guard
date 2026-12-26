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

use guard_command::contained_expectation::unfinished;

/// A launch needs a check that finished: the first may have run out of time,
/// and the sandbox runs nothing the user's command rules were not checked on.
pub(super) fn finished(receipt: &Map<String, Value>) -> Result<(), Failure> {
    if unfinished(receipt) {
        return Err(Failure::invalid(UNFINISHED_MESSAGE));
    }
    Ok(())
}

#[cfg(test)]
#[path = "contained_workspace_sink_entry_check_tests.rs"]
mod tests;
