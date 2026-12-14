//! GSB-T121: a built-in tool never reaches Guard's own daemon.
//!
//! The daemon serves the approval center and its control routes on loopback.
//! A fetch, read or MCP tool that names one of its ports in a URL argument
//! could read a pending review or post an answer, so the call is refused
//! outright rather than reviewed: a review would offer the person a button
//! that lets the agent answer its own request. Browser drivers are refused
//! the same origin by R-SELF; this covers every other tool.

use guard_contracts::{PreToolActionV1, PreToolResultV1};

use super::super::extract::GenericSignals;
use super::super::result::generic_result;
use super::super::web_fetch::read_tool_urls;
use crate::browser_guard_origin::is_guard_origin;

pub(super) const REASON_CODE: &str = "native_guard_control_surface";
const REASON: &str = "HOL Guard refused a tool call that reaches Guard's own approval center or \
     control routes. Answer the request in HOL Guard Desktop or the approval center yourself.";

/// The refusal for a call whose URL arguments name Guard's daemon.
pub(super) fn refusal(
    action: &PreToolActionV1,
    signals: &GenericSignals,
) -> Option<PreToolResultV1> {
    names_guard_origin(signals)
        .then(|| generic_result(action.clone(), "block", REASON_CODE, REASON))
}

fn names_guard_origin(signals: &GenericSignals) -> bool {
    signals
        .url_values
        .iter()
        .map(String::as_str)
        .chain(read_tool_urls(signals))
        .any(is_guard_origin)
}

#[cfg(test)]
#[path = "generic_guard_origin_tests.rs"]
mod tests;
