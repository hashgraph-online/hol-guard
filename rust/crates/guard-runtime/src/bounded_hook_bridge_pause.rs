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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::bounded_hook_bridge::{restarted_route, DAEMON_BUDGET};
    use crate::bounded_hook_bridge_render::failure_output;
    use crate::claude_hook_bridge_fixture::GuardHome;
    use crate::codex_hook_bridge_direct_resident::DirectMiss;

    #[test]
    fn a_deferred_containment_timeout_still_denies_when_no_daemon_answers() {
        let home = GuardHome::new("bounded-deferred-containment-timeout");
        let config = BridgeConfig {
            harness: "copilot".to_owned(),
            guard_home: home.home.clone(),
            timeout: Duration::from_secs(20),
            start_command: Vec::new(),
        };
        let command = "trap 'cat package.json' EXIT; \
                       python3 -m json.tool package.json >/dev/null";
        let prepared = Prepared {
            data: serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {
                    "command": command
                },
            })
            .to_string(),
            event_name: "PreToolUse".to_owned(),
            mapped: false,
            collision: false,
        };
        // A typed resident timeout returns DirectMiss::Defer. Neither a
        // daemon nor a resident is available in this isolated Guard home.
        let route = restarted_route(
            &config,
            prepared,
            Instant::now() + config.timeout,
            DAEMON_BUDGET,
            None,
            DirectMiss::Defer,
        );
        let Route::Fail { event_name, unmap } = &route else {
            panic!("unavailable daemon returned a runnable route: {route:?}");
        };
        let (stdout, exit_code) = failure_output(&config.harness, event_name, *unmap);
        let answer: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(exit_code, 0);
        assert_eq!(answer["permissionDecision"], "deny");
        assert!(answer.get("approval_request_id").is_none());
    }
}
