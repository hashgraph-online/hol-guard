//! Whether the resident can decide a relay session's calls at all.
//!
//! Some deferrals do not depend on the call: they follow from the config the
//! lane binds or from what the store holds. A session under such a binding
//! would defer, and refuse, every call the proxy would prompt for or read
//! remote policy for. The relay asks before it starts the MCP server and
//! hands such a session to the Python proxy, which decides those calls as it
//! does without the relay:
//!
//! - a store holding a policy bundle the resident cannot judge the way the
//!   daemon would, with a row this harness's lookups reach, remote policy
//!   rows, or saved rows whose
//!   integrity state is not the protected one the daemon published. A bundle
//!   whose rows are all bound to other harnesses hands nothing off: no lookup
//!   here reads one.
//!
//! A blocked-request mode or receipt redaction level the bound configs do
//! not agree on is not checked here: each call reads it from the session's
//! own config, as the proxy does (`mcp_relay_decide_session_config.rs`). An
//! `ask` mode the binding carries without the approval center or review OAuth
//! source the daemon binds with it keeps the session native
//! (`mcp_relay_lane`): the calls the resident decides without the
//! queue route still run, and each call it would queue is refused. The route
//! is native under `safe-alternative`, and under `ask`
//! (`mcp_relay_decide_ask.rs`).
//!
//! Extension layers the publisher could not read hand nothing off either. The
//! call is decided with the layers marked unavailable. Contributed tools are
//! decided from the admitted snapshot's compiled controls, which bound
//! activation, lockdown and quarantine at admission and never read request
//! layers, so the missing layers change no decision.
//!
//! `mode = "observe"` alone hands nothing off: the resident takes its
//! observe-forward route and its downgrade of a pending saved approval
//! (`mcp_relay_decide_observe.rs`). A package call the proxy would prompt
//! for before its package lane still defers per call, under either mode
//! (`mcp_relay_decide_ask.rs`).
//!
//! This only steers which launcher runs. Each call is still admitted by
//! `mcp_relay_decide`, which repeats every check and refuses whatever it does
//! not decide, so a binding or store that changes mid-session still fails
//! closed.

use std::path::Path;

use super::{store, view, ASK_MODE};
use crate::policy_store::policy_store_direct_lane::DirectLaneBinding;

/// `blocked_request_mode`, under which the queue route blocks natively.
const SAFE_ALTERNATIVE_MODE: &str = "safe-alternative";
const SESSION_REVIEW_MODE: &str = "mcp_relay_session_review_mode";

/// `Ok` when the binding and store leave every call to the resident.
pub(crate) fn session_decidable(
    binding: &DirectLaneBinding,
    guard_home: &str,
    harness: &str,
) -> Result<(), &'static str> {
    // A view that does not bind the harness defers every call.
    view::harness_view(binding.mcp_relay.as_ref(), harness)?;
    let review = &binding.review;
    let queue_native = match review.blocked_request_mode.as_deref() {
        Some(SAFE_ALTERNATIVE_MODE) => true,
        // The `ask` branch writes the call's approval request itself, so it
        // needs the center it links and the OAuth source the row is written
        // with.
        Some(ASK_MODE) => {
            review.review_oauth_source.is_some()
                && super::settlement::live_approval_center_origin(
                    guard_home,
                    review.approval_center_origin.as_deref(),
                )
                .is_some()
        }
        // Each call reads the session config's mode instead.
        None => true,
        Some(_) => false,
    };
    if !queue_native {
        return Err(SESSION_REVIEW_MODE);
    }
    if let Some(connection) = store::open(Path::new(guard_home))? {
        store::saved(&connection, binding, guard_home, harness)?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[path = "mcp_relay_decide_session_tests.rs"]
mod tests;
