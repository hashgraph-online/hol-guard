//! The remaining-time hint one daemon post carries.

use std::time::Instant;

use crate::claude_hook_bridge_http::remaining;
use crate::hook_env_stamp::with_remaining_hint;

/// The hook text one daemon post carries, for the time that post will wait.
///
/// Qoder's host timeout grows with the configured approval wait and is never
/// below 30 s, so a hook that may carry an approval request waits far longer
/// than the shorter-waiting routes do. The daemon therefore admits its review
/// for as long as this post waits for it. Without the hint the daemon holds a
/// qoder tool hook to the 3 s window those routes get, which is under the
/// scheduler's own service estimate and refuses the review before it starts.
///
/// `transport` is this post's own deadline, so the hint never promises more
/// than the bridge waits: a post made late in the hook's life hints the shorter
/// time it has left, and the daemon's admission window follows it. Every other
/// harness keeps the payload it read.
pub(super) fn hinted_data(harness: &str, data: &str, transport: Instant) -> String {
    if harness != "qoder" {
        return data.to_owned();
    }
    with_remaining_hint(data, remaining(transport).as_millis()).unwrap_or_else(|_| data.to_owned())
}
