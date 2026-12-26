//! What the native Codex bridge does with a daemon answer after rendering
//! it, as Python's bridge `main` does through `_bridge_output`.
//!
//! For a `PreToolUse` deny, `_bridge_output` changes the answer only in two
//! ways: `route_codex_containment` rewrites a sandbox requirement, and
//! `apply_browser_approval_wait` holds a deny that names a pending browser
//! approval. Both run natively (see `contain` and `approval`), as does the
//! transition observation written before it (see `observation`). Any other
//! answer comes out of `_bridge_output` as `codex_hook_response(response)`,
//! which the native bridge renders identically.

use std::time::{Duration, Instant};

use super::approval::{pending_pretool_approval, Pending};
use crate::codex_hook_response::PRE_TOOL_USE;
use crate::pyjson::PyVal;

/// What follows the native render of one daemon answer.
#[derive(Debug, PartialEq)]
pub(super) enum Post {
    /// The render is the answer.
    Native,
    /// `route_codex_containment` settles the sandbox requirement first.
    Contain,
    /// The deny waits for the browser's decision on this request.
    Approval(Pending),
}

/// How `_bridge_output` would treat `response`.
pub(super) fn post_render(response: &PyVal, event_name: &str) -> Post {
    if event_name != PRE_TOOL_USE {
        return Post::Native;
    }
    // `route_codex_containment` acts only on this exact policy action.
    if matches!(response.get("policy_action"), Some(PyVal::Str(text)) if text == "sandbox-required")
    {
        return Post::Contain;
    }
    pending_pretool_approval(response, event_name).map_or(Post::Native, Post::Approval)
}

/// How long before the hook's own deadline the browser wait gives up.
///
/// Codex lets a `PreToolUse` hook that outlives its timeout through, so the
/// deny must reach Codex before that timer fires. Codex starts the timer when
/// it launches the hook, before this process has read its input, and on a
/// loaded host that launch gap plus a late wake-up has exceeded the two-second
/// grace: the call ran after Guard had already refused it.
const APPROVAL_WAIT_MARGIN: Duration = Duration::from_secs(20);

/// When the browser wait stops: `APPROVAL_WAIT_MARGIN` before the hook's
/// deadline, or halfway to it when the whole budget is shorter than that.
pub(crate) fn approval_deadline(input_ready: Instant, timeout: Duration) -> Instant {
    input_ready + approval_wait(timeout)
}

/// How long the browser wait lasts inside a hook budget of `timeout`. The
/// installed Codex hook budget adds `APPROVAL_WAIT_MARGIN` on top of the
/// configured wait, so the person still gets the whole configured time.
pub(super) fn approval_wait(timeout: Duration) -> Duration {
    timeout
        .saturating_sub(APPROVAL_WAIT_MARGIN)
        .max(timeout / 2)
}

#[cfg(all(test, unix))]
#[path = "codex_hook_bridge_handoff_tests.rs"]
mod tests;
