//! A stale written-script receipt cannot bind the authorized write to the
//! file identity and immutable program used by the subsequent launch.
//! Keep recognizing this chain, but never run either half.

use super::*;

const UNBOUND_WRITE: &str =
    "Guard cannot safely bind this script's write to its launch; nothing ran.";

pub(super) fn run(
    _payload: &Map<String, Value>,
    _workspace: &Path,
    _authority: &Authority<'_>,
    _first: &Map<String, Value>,
    _signals: &process::Signals,
) -> Outcome<i32> {
    Err(Failure::invalid(UNBOUND_WRITE))
}

#[cfg(test)]
#[path = "contained_workspace_sink_written_tests.rs"]
mod tests;
