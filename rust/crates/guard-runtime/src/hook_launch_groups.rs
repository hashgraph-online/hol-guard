//! Launch progress for a client whose launcher stops answering.
//!
//! A launch announces before spawning and after containment starts. A client
//! can preserve uncertainty when the launcher is lost. A POSIX process group
//! number and an observed start marker are not a retained ownership handle;
//! only the original supervisor can safely settle a lost group.

use std::io::Write;

use serde::Deserialize;
use serde_json::{json, Value};

/// Compatibility input from callers that once requested numeric group cleanup.
/// It is accepted but never used to signal or confirm a process.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LostGroup {
    #[serde(rename = "pid")]
    _pid: u32,
    #[serde(rename = "marker")]
    _marker: Option<String>,
}

/// Set on the launcher alone to ask for the launch lines. It is not a request
/// field because an earlier runtime refuses a request with one it does not know.
pub(crate) const ANNOUNCE_VARIABLE: &str = "HOL_GUARD_HOOK_LAUNCH_ANNOUNCE";

pub(crate) fn announcing() -> bool {
    std::env::var_os(ANNOUNCE_VARIABLE).is_some_and(|value| value == "1")
}

fn announce(line: &Value) -> std::io::Result<()> {
    let mut out = std::io::stdout();
    writeln!(out, "{line}").and_then(|()| out.flush())
}

/// Written before the child exists. The child must not start when this fails,
/// even though a lost launcher's silence alone is not a proof of no child.
pub(crate) fn announce_starting() -> std::io::Result<()> {
    announce(&json!({ "launch": "starting" }))
}

/// Written as soon as the child exists. Without it the client still knows a
/// child was started, and keeps refusing until that is settled.
pub(crate) fn announce_started(pid: u32) {
    let marker = crate::resident_process_identity::process_start_marker(pid).ok();
    let _ = announce(&json!({ "launch": "started", "pid": pid, "marker": marker }));
}

/// A lost POSIX group cannot be settled without a retained, lifetime-safe
/// ownership handle. Keep the compatibility reply empty: neither a numeric
/// signal, an absent group nor a different leader proves descendants ended.
/// Windows callers retain their existing non-breakaway job proof locally.
pub(crate) fn stop_lost(_groups: &[LostGroup]) -> Vec<u32> {
    Vec::new()
}

#[cfg(test)]
#[path = "hook_launch_groups_tests.rs"]
mod tests;
