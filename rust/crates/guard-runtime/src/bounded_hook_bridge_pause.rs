//! The pause a hook takes once no daemon answered it, and the one continue a
//! live resident may answer instead.

use std::time::{Duration, Instant};

use super::{BridgeConfig, Prepared, Route};
use crate::bounded_hook_bridge_render::{emergency_safe_output, event_pauses_when_unavailable};
use crate::claude_hook_bridge_http::remaining;
use crate::pyjson::{self, PyVal};

/// The route for a hook no daemon answered: the pause, unless a live
/// resident continues the call under the ratified emergency-safe profile.
///
/// The pause is the right default, and it stays the default: the resident is
/// asked only here, once the daemon has failed and the bridge is about to
/// write the fail-closed payload, and only about a hook that payload would
/// pause. The resident holds the proofs the profile requires and continues
/// nothing outside it, so anything else comes back a defer and the hook
/// pauses as it did before this ask existed.
pub(super) fn paused_route(
    config: &BridgeConfig,
    prepared: &Prepared,
    deadline: Instant,
    budget: Duration,
) -> Route {
    emergency_safe_route(config, prepared, deadline, budget).unwrap_or_else(|| prepared.failed())
}

/// The continue a live resident answered under the emergency-safe profile,
/// or `None` to pause the hook.
///
/// The resident answers the finished harness payload, so it is written as it
/// stands. Half the time left bounds the ask, which leaves the pause its own
/// room: a resident that does not answer in that time costs the hook nothing
/// but the wait.
fn emergency_safe_route(
    config: &BridgeConfig,
    prepared: &Prepared,
    deadline: Instant,
    budget: Duration,
) -> Option<Route> {
    if !event_pauses_when_unavailable(&prepared.event_name) {
        return None;
    }
    let rpc_deadline = deadline.min(Instant::now() + (remaining(deadline) / 2).min(budget));
    let answer = crate::codex_hook_bridge_direct::bounded_emergency_safe_answer(
        &config.harness,
        &config.guard_home,
        &prepared.event_name,
        &prepared.data,
        rpc_deadline,
    )
    .ok()?;
    emergency_safe_response(prepared, &answer, deadline)
}

/// The route for what the resident continued with, or `None` to pause.
///
/// A resident that answered something other than a mapping, or a lone
/// surrogate this bridge cannot write back as Python does, is read as no
/// answer at all. So is one that answered after the deadline: the hook is
/// out of time either way, and the pause is what the caller writes.
pub(super) fn emergency_safe_response(
    prepared: &Prepared,
    answer: &str,
    deadline: Instant,
) -> Option<Route> {
    let parsed = pyjson::parse_mapping_lone_surrogates(answer).ok()?;
    let PyVal::Dict(response) = &parsed.value else {
        return None;
    };
    let unmap = prepared.mapped || parsed.mapped;
    if unmap && (prepared.collision || parsed.collision) {
        return None;
    }
    if Instant::now() >= deadline {
        return None;
    }
    let rendered = emergency_safe_output(response, unmap);
    Some(Route::Respond {
        stdout: rendered.stdout,
        stderr: rendered.stderr,
        exit_code: rendered.exit_code,
    })
}
