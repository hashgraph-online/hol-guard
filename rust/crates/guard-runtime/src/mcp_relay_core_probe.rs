//! BP-T062: the page probe the relay sends before a site grant covers a call
//! that names no URL.
//!
//! The authority asks for it only when a grant would allow the call on a page
//! the relay has not confirmed (`mcp_relay_decide_page.rs`). The probe is the
//! read-only call the driver's first-party profile declares, sent under an id
//! the relay owns, and it is Guard's own call: the host never sees it or its
//! answer.
//!
//! - The wait is bounded and short. A probe that times out, errors or reports
//!   no single page leaves the page unknown, so the call is reviewed. A late
//!   answer is dropped by its id when it arrives.
//! - A missed probe never quarantines the child, as a missed decided call
//!   does: the call it was for was not written.
//! - One probe per call. A second request for one decides nothing.
//! - The answer holds only while the host sends nothing else. A host message
//!   handled after the probe was sent, while a reverse request or a prompt was
//!   serviced, may have moved the page: the answer is dropped, and a call
//!   decided on it is neither claimed nor written.
//! - No probe is sent while a reverse request is being serviced, because the
//!   wait would hold the host's nested traffic behind it.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use guard_command::mcp_stdio_session::{is_request, response_key};
use serde_json::{json, Value};

use super::{live_id, same_id, ChildEof, ChildLink, Relay, RelayAuthority, CHILD_EOF};
use crate::mcp_relay_host::HostLink;

/// How long the relay waits for the probe's answer. A driver answers its read-only probe at once
/// when it is idle, so this bounds only a stalled or busy driver; one second missed answers from a
/// driver on a loaded host, and the call a site grant covered was then reviewed.
pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// The ids the relay keeps for its own probes.
const ID_PREFIX: &str = "guard-page-probe-";
/// The most late probe answers the relay remembers to drop.
const MAX_LATE: usize = 16;

/// The probe ids that timed out, whose answers are dropped when they arrive.
#[derive(Debug, Default)]
pub(super) struct LateProbes(BTreeSet<String>);

impl LateProbes {
    fn remember(&mut self, id: &Value) {
        let Some(key) = response_key(Some(id)) else {
            return;
        };
        if self.0.len() >= MAX_LATE {
            self.0.pop_first();
        }
        self.0.insert(key);
    }

    /// Whether `frame` answers a probe that already timed out; it is spent.
    pub(super) fn take(&mut self, frame: &Value) -> bool {
        if is_request(frame) || live_id(frame.get("id")).is_none() {
            return false;
        }
        response_key(frame.get("id")).is_some_and(|key| self.0.remove(&key))
    }
}

/// An id no host is expected to send: the prefix, this session's nonce and a
/// counter.
fn probe_id(nonce: u64, count: u64) -> Value {
    Value::String(format!("{ID_PREFIX}{nonce:016x}-{count}"))
}

/// A nonce for this relay session's probe ids.
pub(super) fn session_nonce() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos() as u64);
    now ^ (u64::from(std::process::id()) << 32)
}

impl<C: ChildLink, H: HostLink, A: RelayAuthority> Relay<C, H, A> {
    /// Send the probe with `params` and wait for its answer. `Ok(None)` is a
    /// probe that was not sent or not answered in time.
    pub(super) fn probe_page(&mut self, params: Value) -> Result<Option<Value>, String> {
        if self.depth > 0 || !params.is_object() {
            return Ok(None);
        }
        self.probes += 1;
        let id = probe_id(self.probe_nonce, self.probes);
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": params,
        });
        // The driver's own reads for the probe belong to it, as an allowed call's do.
        let _cover = crate::browser_relay_call_cover::ProbeCover::new(&request);
        self.child.send(&request)?;
        let deadline = Instant::now() + self.probe_timeout;
        loop {
            if let Some(response) = self.child_responses.pop(&id) {
                return Ok(Some(response));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.late_probes.remember(&id);
                return Ok(None);
            }
            match self.child.next(left) {
                Ok(Some(frame)) if same_id(frame.get("id"), Some(&id)) && !is_request(&frame) => {
                    return Ok(Some(frame));
                }
                Ok(Some(frame)) => self.multiplex(frame)?,
                Ok(None) => {
                    self.late_probes.remember(&id);
                    return Ok(None);
                }
                Err(ChildEof) => return Err(CHILD_EOF.to_owned()),
            }
        }
    }
}
