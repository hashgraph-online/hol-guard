//! How the native Codex bridge gets a daemon answer: the live resident
//! first, then the authenticated daemon, then, when the daemon is down, did
//! not answer or reported a process failure, the daemon again after the
//! install-time `start_command` ran. Python's bridge started the daemon the
//! same way and waited for it with `await_started_daemon`.
//!
//! An overloaded daemon is never restarted. After the start the bridge asks
//! again only while the daemon looks not yet up before the hook was sent,
//! so the hook reaches the daemon at most once more. Anything else is
//! `None`, which the bridge answers with the fail-closed answer.

use std::path::Path;
use std::time::{Duration, Instant};

use super::{
    clear_start_failure, guard_home, recovery, route_response, BridgeConfig, Prepared, Route,
};
use crate::claude_hook_bridge_http::remaining;
use crate::codex_hook_bridge_direct::{direct_answer_reporting, CODEX};
use crate::codex_hook_bridge_direct_resident::DirectMiss;
use crate::codex_hook_bridge_transport::{authenticated_codex_hook_response, HookFailure};
use crate::codex_hook_response::STARTING_REASON;
use crate::hook_bridge_daemon_start::{await_daemon, start_daemon, Attempt, TRANSPORT_FAILURE};

const OVERLOAD: &str = "overload";

/// One authenticated exchange capped at `cap`, inside `deadline`, naming
/// why the resident did not answer.
fn ask_daemon(
    config: &BridgeConfig,
    prepared: &Prepared,
    deadline: Instant,
    cap: Duration,
    miss: DirectMiss,
) -> Result<String, HookFailure> {
    let rpc_deadline = Instant::now() + remaining(deadline).min(cap);
    authenticated_codex_hook_response(
        Path::new(&config.state_path),
        &config.query,
        &prepared.data,
        rpc_deadline,
        miss,
    )
}

/// The route for the answer to `prepared`, or `None` to fail it closed.
pub(super) fn daemon_route(
    config: &BridgeConfig,
    prepared: &Prepared,
    deadline: Instant,
    cap: Duration,
) -> Option<Route> {
    let rpc_deadline = Instant::now() + remaining(deadline).min(cap);
    let direct = guard_home(&config.state_path).map_or(Err(DirectMiss::NoState), |home| {
        direct_answer_reporting(
            CODEX,
            &home,
            &config.query,
            &prepared.event_name,
            &prepared.data,
            rpc_deadline,
        )
    });
    // A resident answer the bridge restarts on is one it could not use.
    let mut miss = DirectMiss::Unanswered;
    let first = match direct {
        // A resident answer never touched the daemon, so its start-failure
        // marker stays as it was.
        Ok(text) => match settle(config, prepared, &text) {
            Route::Restart => TRANSPORT_FAILURE,
            route if !still_starting(&route) => return Some(route),
            route => return Some(once_started(config, prepared, deadline, cap, miss, route)),
        },
        Err(reported) => {
            miss = reported;
            match ask_daemon(config, prepared, deadline, cap, miss) {
                Ok(text) => match settle(config, prepared, &text) {
                    Route::Restart => TRANSPORT_FAILURE,
                    route => {
                        let route = once_started(config, prepared, deadline, cap, miss, route);
                        return Some(answered(config, route));
                    }
                },
                Err(failure) => failure.error.failure_kind(),
            }
        }
    };
    if first == OVERLOAD {
        return None;
    }
    restarted_route(config, prepared, deadline, cap, first, miss)
}

/// `route_response` for one daemon answer. An answer that says the daemon
/// could not decide is replaced only for a recovery command; a restart
/// request and every verdict are left as they are.
fn settle(config: &BridgeConfig, prepared: &Prepared, text: &str) -> Route {
    match route_response(text, &prepared.event_name) {
        Route::Restart => Route::Restart,
        route => recovery::bootstrap_for_answer(config, prepared, text).unwrap_or(route),
    }
}

/// A daemon answered: its start-failure marker is cleared, as Python does.
fn answered(config: &BridgeConfig, route: Route) -> Route {
    clear_start_failure(&config.state_path);
    route
}

/// Start the daemon with `failure_kind` and ask it once more while it comes
/// up. A second process failure is not restarted again.
fn restarted_route(
    config: &BridgeConfig,
    prepared: &Prepared,
    deadline: Instant,
    cap: Duration,
    failure_kind: &str,
    miss: DirectMiss,
) -> Option<Route> {
    let home = guard_home(&config.state_path);
    if !start_daemon(
        &config.start_command,
        failure_kind,
        deadline,
        home.as_deref(),
    ) {
        return None;
    }
    let text = await_daemon(deadline, || {
        match ask_daemon(config, prepared, deadline, cap, miss) {
            Ok(text) => Attempt::Settled(Some(text)),
            Err(failure) if failure.not_up => Attempt::NotUp,
            Err(_) => Attempt::Settled(None),
        }
    })??;
    match settle(config, prepared, &text) {
        Route::Restart => None,
        route => {
            let route = once_started(config, prepared, deadline, cap, miss, route);
            Some(answered(config, route))
        }
    }
}

/// Whether the daemon refused only because it is still starting.
fn still_starting(route: &Route) -> bool {
    match route {
        Route::Respond(text) => text.contains(STARTING_REASON),
        Route::Observed(_, route) => still_starting(route),
        _ => false,
    }
}

/// `route`, or the answer a daemon that was still starting gives within the
/// start window. A refusal for starting reviewed nothing, so asking again is
/// safe; when the window ends the refusal stands and says to retry.
fn once_started(
    config: &BridgeConfig,
    prepared: &Prepared,
    deadline: Instant,
    cap: Duration,
    miss: DirectMiss,
    route: Route,
) -> Route {
    if !still_starting(&route) {
        return route;
    }
    let ready = await_daemon(deadline, || {
        match ask_daemon(config, prepared, deadline, cap, miss) {
            Ok(text) => match settle(config, prepared, &text) {
                Route::Restart => Attempt::NotUp,
                next if still_starting(&next) => Attempt::NotUp,
                next => Attempt::Settled(Some(next)),
            },
            Err(failure) if failure.not_up => Attempt::NotUp,
            Err(_) => Attempt::Settled(None),
        }
    });
    ready.flatten().unwrap_or(route)
}
