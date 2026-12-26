//! Windows has no request writer in the resident. A call its sandbox runs
//! goes to the daemon, which writes the request and rewrites the call; an
//! answer returned from here would leave the denial that names the sandbox
//! as the last word on the call.

use super::{HookDirectDefer, Routed, SinkTarget};
use crate::hook_decision_containment_route::windows_sink_answers;
use serde_json::{Map, Value};

pub(super) fn write_and_route(
    _temp: &std::path::Path,
    _payload: &Map<String, Value>,
    _original: &Map<String, Value>,
    target: &SinkTarget<'_>,
    _native: Option<&str>,
) -> Result<Option<Routed>, HookDirectDefer> {
    if windows_sink_answers(target.harness) {
        return Err(HookDirectDefer::ContainedRouteFailed);
    }
    Ok(None)
}

#[cfg(all(test, windows))]
#[path = "hook_direct_contained_defer_tests.rs"]
mod tests;
