//! Native bounded hook bridge: the daemon path of `main_from_argv` in
//! `adapters/bounded_cli_hook_bridge.py` for Copilot, Kimi, Devin, ZCode,
//! OpenClaw and Muse. Those harnesses run
//! `guard-runtime bounded-hook-bridge <python> -I -c <bootstrap> <config>`
//! once per hook. The native bridge reads the hook within its deadline,
//! posts it to the loopback Guard daemon with the daemon auth token and
//! renders the daemon's answer for the harness. Grok runs its generated
//! client instead, `<python> -I <script> <config>`, which
//! `bounded_hook_bridge_grok` answers.
//!
//! A hook that is too large, cannot be decoded or is not a JSON object gets
//! the fixed fail-closed payload Python writes for it, and so does a daemon
//! answer the bridge cannot render. A clean daemon answer is rendered here.
//! When no daemon is reachable, or the daemon did not answer, the bridge
//! runs the install-time `start_command` and sends the hook once to a daemon
//! that came up since; a daemon that was already asked is never asked
//! twice. Without such an answer the hook fails closed. An install whose
//! config predates `start_command` gets the command that install would
//! write, built from its config. A lone surrogate is forwarded and rendered
//! as the `\udXXX` escape Python's `json.dumps` writes for it.
//!
//! Past the hook deadline, or when stdin cannot be read in time, the native
//! bridge writes the same fixed fail-closed payload Python writes. The
//! native bridge never decides a verdict, and Python never decides one for
//! it.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::bounded_hook_bridge_render::{
    daemon_response_to_native, emergency_safe_output, event_name, event_pauses_when_unavailable,
    Rendered, FAILURE_REASON,
};
use crate::claude_hook_bridge_http::remaining;
use crate::codex_hook_bridge_direct_resident::DirectMiss;
use crate::hook_bridge_daemon_start::{await_daemon, start_daemon, Attempt, TRANSPORT_FAILURE};
use crate::hook_env_stamp::{
    current_environment, stamp_hook_input_text, with_remaining_hint, Stamp,
};
use crate::pyjson::{self, PyVal, SurrogateMapped};

#[cfg(unix)]
#[path = "bounded_hook_bridge_input.rs"]
mod input;
#[cfg(windows)]
#[path = "bounded_hook_bridge_input_windows.rs"]
mod input;
pub(crate) use input::read_hook_input;
#[path = "bounded_hook_bridge_daemon.rs"]
mod daemon;
#[path = "bounded_hook_bridge_devin.rs"]
mod devin;
use daemon::post_hook;
pub(crate) use daemon::{
    daemon_target, post_hook_reply_missed, transport_deadline, DaemonTarget, PostFailure,
};
#[path = "bounded_hook_bridge_muse.rs"]
pub(crate) mod muse;
#[path = "bounded_hook_bridge_output.rs"]
mod output;
pub(crate) use output::write_stdout;
use output::{emit, fail};

pub(crate) const BRIDGE_COMMAND: &str = "bounded-hook-bridge";
pub(crate) const BRIDGE_FEATURE: &str = "bounded-hook-bridge-v1";
/// The bounded bridge also answers Muse. A runtime without it refuses a Muse
/// config, so an install registers Muse natively only with this feature.
pub(crate) const MUSE_BRIDGE_FEATURE: &str = "bounded-hook-bridge-muse-v1";

pub(crate) const MAX_HOOK_INPUT_BYTES: usize = 1_000_000;
const READ_CHUNK: usize = 65_536;
const MAX_STATE_BYTES: u64 = 64 * 1024;
const MAX_TOKEN_BYTES: u64 = 4096;
pub(crate) const DAEMON_BUDGET: Duration = Duration::from_secs(5);
pub(crate) const PROMPT_DAEMON_BUDGET: Duration = Duration::from_secs(10);
const STATE_FILE: &str = "daemon-state.json";
const TOKEN_FILE: &str = "daemon-auth-token";
const OVERSIZE_REASON: &str =
    "HOL Guard blocked this action because hook input exceeded the safe size limit.";
const DEFAULT_EVENT: &str = "PreToolUse";
const HOOK_DEADLINE: &str = "daemon hook deadline exhausted";

#[path = "bounded_hook_bridge_config.rs"]
mod config;
#[cfg(unix)]
#[path = "bounded_hook_bridge_successor.rs"]
mod successor;
pub(crate) use config::{config_argument, parse_launch_config, positive_seconds, BridgeConfig};
use config::{frozen_launch, refuse_config};
#[cfg(unix)]
use successor::successor_route;

#[derive(Debug, PartialEq)]
pub(crate) enum Input {
    Read(Vec<u8>),
    /// The deadline passed or stdin failed: Python's `_emit_failure`.
    Failed,
}

/// A hook the daemon can be asked about: the stamped text and its event.
/// `mapped` when it held a lone surrogate; `collision` when it held a
/// genuine U+F0000..U+F07FF character, which a mapped one would mimic.
#[derive(Debug, PartialEq)]
pub(crate) struct Prepared {
    pub(crate) data: String,
    pub(crate) event_name: String,
    pub(crate) mapped: bool,
    pub(crate) collision: bool,
}

impl Prepared {
    fn failed(&self) -> Route {
        Route::Fail {
            event_name: self.event_name.clone(),
            unmap: self.mapped,
        }
    }

    /// `_daemon_response_to_native` for `answer`, `None` for an answer that
    /// is not an object or whose lone surrogates cannot be told apart.
    ///
    /// `guard_home` is the home this bridge was launched against, which an
    /// authority block names in the recovery command it offers.
    ///
    /// Muse waits for the approvals a review names before it renders, so
    /// its answer is bounded by the hook's `deadline`.
    fn render(
        &self,
        harness: &str,
        answer: &SurrogateMapped,
        guard_home: &Path,
        deadline: Instant,
    ) -> Option<Rendered> {
        let PyVal::Dict(entries) = &answer.value else {
            return None;
        };
        let unmap = self.mapped || answer.mapped;
        if unmap && (self.collision || answer.collision) {
            return None;
        }
        if harness == "muse" {
            let daemon = daemon_target(guard_home, harness);
            return Some(muse::muse_answer(
                entries,
                &self.event_name,
                unmap,
                guard_home,
                daemon.as_ref(),
                deadline,
            ));
        }
        // A settled Qoder wait rewrites the answer before the generic
        // renderer; a lone surrogate cannot cross the rewrite's round-trip,
        // so such an answer renders without waiting.
        if harness == "qoder" && !unmap {
            if let Some(waited) = daemon_target(guard_home, harness).and_then(|daemon| {
                muse::qoder_waited(entries, &self.event_name, guard_home, &daemon, deadline)
            }) {
                return daemon_response_to_native(
                    &waited,
                    harness,
                    &self.event_name,
                    unmap,
                    Some(guard_home),
                );
            }
        }
        daemon_response_to_native(entries, harness, &self.event_name, unmap, Some(guard_home))
    }
}

/// `_event_name(text)`, for text that may not parse as an object, and
/// whether a lone surrogate in it is written back as its escape.
fn text_event_name(text: &str) -> (String, bool) {
    match pyjson::parse_mapping_lone_surrogates(text) {
        Ok(parsed) => (
            event_name(text, &parsed.value),
            parsed.mapped && !parsed.collision,
        ),
        Err(_) => (event_name(text, &PyVal::Null), false),
    }
}

/// `read_hook_input`'s decode and `stamp_hook_input_text`, for input the
/// native bridge forwards exactly as Python would; anything else is the
/// `Route::Refuse` Python answers it with.
pub(crate) fn prepare(raw: &[u8]) -> Result<Prepared, Route> {
    let refused = |text: &str, reason| {
        let (event_name, unmap) = text_event_name(text);
        Route::Refuse {
            event_name,
            reason,
            unmap,
        }
    };
    if raw.len() > MAX_HOOK_INPUT_BYTES {
        // `_HookInputError.prefix`: the first bytes, decoded leniently.
        let prefix = String::from_utf8_lossy(&raw[..MAX_HOOK_INPUT_BYTES]);
        return Err(refused(&prefix, OVERSIZE_REASON));
    }
    let body = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    // Undecodable input is `_emit_failure(input_text="{}")`.
    let text = std::str::from_utf8(body).map_err(|_| refused("{}", FAILURE_REASON))?;
    // Nesting Python cannot read, or text it cannot round-trip, is refused.
    let Stamp::Text(data) = stamp_hook_input_text(text, &current_environment()) else {
        return Err(refused(text, FAILURE_REASON));
    };
    let Ok(parsed) = pyjson::parse_mapping_lone_surrogates(&data) else {
        return Err(refused(&data, FAILURE_REASON));
    };
    // Every harness sends an object; anything else is refused. The stamp
    // already refused a lone surrogate beside a genuine mapped-range one.
    if parsed.value.as_dict().is_none() || (parsed.mapped && parsed.collision) {
        return Err(refused(&data, FAILURE_REASON));
    }
    let event_name = event_name(&data, &parsed.value);
    Ok(Prepared {
        data,
        event_name,
        mapped: parsed.mapped,
        collision: parsed.collision,
    })
}

/// What the native bridge does with one hook.
#[derive(Debug, PartialEq)]
pub(crate) enum Route {
    /// Write the rendered daemon answer.
    Respond {
        stdout: String,
        stderr: String,
        exit_code: i32,
    },
    /// Write Python's fixed fail-closed payload for this event.
    Fail { event_name: String, unmap: bool },
    /// Write Python's fail-closed payload for this event and reason;
    /// `unmap` writes a lone surrogate in the event back as its escape.
    Refuse {
        event_name: String,
        reason: &'static str,
        unmap: bool,
    },
}

/// [`route_hook_from`] for a bridge that never hands its hook on.
#[cfg(all(test, unix))]
pub(crate) fn route_hook(config: &BridgeConfig, raw: &[u8], deadline: Instant) -> Route {
    route_hook_from(config, raw, deadline, None)
}

/// The daemon path of `run_bounded_cli_hook` after the input was read: a
/// live resident's answer, else the answer of the newer bridge the resident
/// runs, else the daemon's. `python_argv` is the hook's command, which a
/// newer bridge is run with.
pub(crate) fn route_hook_from(
    config: &BridgeConfig,
    raw: &[u8],
    deadline: Instant,
    python_argv: Option<&[String]>,
) -> Route {
    let mut prepared = match prepare(raw) {
        Ok(prepared) => prepared,
        Err(refused) => return refused,
    };
    devin::apply(&config.harness, &mut prepared);
    if Instant::now() >= deadline {
        return prepared.failed();
    }
    let budget = if prepared.event_name == "UserPromptSubmit" {
        PROMPT_DAEMON_BUDGET
    } else {
        DAEMON_BUDGET
    };
    let hinted = hinted_data(&config.harness, &prepared.data, budget);
    let miss = match direct_route(config, &prepared, deadline, budget) {
        Ok(route) => return route,
        Err(miss) => miss,
    };
    if let (DirectMiss::NoResident, Some(python_argv)) = (miss, python_argv) {
        if let Some(route) = successor_route(config, &prepared, python_argv, raw, deadline) {
            return route;
        }
    }
    let left = remaining(deadline);
    let failed = match daemon_target(&config.guard_home, &config.harness) {
        None => None,
        Some(target) => {
            // Too little time for a request means the deadline is all but spent.
            let Some(transport) = transport_deadline(deadline, left, budget) else {
                return prepared.failed();
            };
            match post_hook(&target, &config.harness, &hinted, transport, Some(miss)) {
                Some(answer) => {
                    let rendered =
                        prepared.render(&config.harness, &answer, &config.guard_home, deadline);
                    return answered_route(rendered, &prepared, deadline);
                }
                None => Some(target),
            }
        }
    };
    restarted_route(
        config,
        prepared,
        &hinted,
        deadline,
        budget,
        failed.as_ref(),
        miss,
    )
}

/// The hook text a daemon post carries. Qoder's host timeout grows with the
/// configured approval wait and is never below 30 s, so a hook that may carry
/// an approval request waits far longer than the shorter-waiting routes do. The
/// daemon therefore admits its review for as long as this bridge will wait for
/// it. Without the hint the daemon holds a qoder tool hook to the 3 s window
/// those routes get, which is under the scheduler's own service estimate and
/// refuses the review before it starts. Every other harness keeps the payload
/// it sent.
fn hinted_data(harness: &str, data: &str, budget: Duration) -> String {
    if harness != "qoder" {
        return data.to_owned();
    }
    with_remaining_hint(data, budget.as_millis()).unwrap_or_else(|_| data.to_owned())
}

#[cfg(not(unix))]
fn successor_route(
    _config: &BridgeConfig,
    _prepared: &Prepared,
    _python_argv: &[String],
    _raw: &[u8],
    _deadline: Instant,
) -> Option<Route> {
    None
}

/// The route once no daemon answered: start one with the configured
/// command and send the hook once to a daemon that came up since. The
/// daemon that `failed` already saw the hook, so it is never sent to again.
fn restarted_route(
    config: &BridgeConfig,
    prepared: Prepared,
    hinted: &str,
    deadline: Instant,
    budget: Duration,
    failed: Option<&DaemonTarget>,
    miss: DirectMiss,
) -> Route {
    // An empty command (no home to start the daemon for) fails closed.
    if config.start_command.is_empty()
        || !start_daemon(
            &config.start_command,
            TRANSPORT_FAILURE,
            deadline,
            Some(&config.guard_home),
        )
    {
        return paused_route(config, &prepared, deadline, budget);
    }
    let started = await_daemon(deadline, || {
        match daemon_target(&config.guard_home, &config.harness) {
            Some(target) if failed.is_none_or(|old| !old.same_daemon(&target)) => {
                Attempt::Settled(target)
            }
            _ => Attempt::NotUp,
        }
    });
    let answer = started.and_then(|target| {
        let transport = transport_deadline(deadline, remaining(deadline), budget)?;
        post_hook(&target, &config.harness, hinted, transport, Some(miss))
    });
    let Some(answer) = answer else {
        return paused_route(config, &prepared, deadline, budget);
    };
    let rendered = prepared.render(&config.harness, &answer, &config.guard_home, deadline);
    answered_route(rendered, &prepared, deadline)
}

/// The route for a hook no daemon answered: the pause, unless a live
/// resident continues the call under the ratified emergency-safe profile.
///
/// The pause is the right default, and it stays the default: the resident is
/// asked only here, once the daemon has failed and the bridge is about to
/// write the fail-closed payload, and only about a hook that payload would
/// pause. The resident holds the proofs the profile requires and continues
/// nothing outside it, so anything else comes back a defer and the hook
/// pauses as it did before this ask existed.
fn paused_route(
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
fn emergency_safe_response(prepared: &Prepared, answer: &str, deadline: Instant) -> Option<Route> {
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

/// The route for an answer the daemon or its resident gave. An answer the
/// bridge cannot render fails closed: it was recorded, so it is never
/// reviewed again.
fn answered_route(rendered: Option<Rendered>, prepared: &Prepared, deadline: Instant) -> Route {
    match rendered {
        Some(rendered) if Instant::now() < deadline => Route::Respond {
            stdout: rendered.stdout,
            stderr: rendered.stderr,
            exit_code: rendered.exit_code,
        },
        _ => prepared.failed(),
    }
}

/// The route for a hook a live resident answered directly, rendered as the
/// daemon's identical answer would be, or why the daemon is asked instead.
fn direct_route(
    config: &BridgeConfig,
    prepared: &Prepared,
    deadline: Instant,
    budget: Duration,
) -> Result<Route, DirectMiss> {
    let rpc_deadline = deadline.min(Instant::now() + (remaining(deadline) / 2).min(budget));
    let answer = crate::codex_hook_bridge_direct::bounded_direct_answer(
        &config.harness,
        &config.guard_home,
        &prepared.event_name,
        &prepared.data,
        rpc_deadline,
    )?;
    // The resident answered and queued the evidence; from here the hook
    // never reaches the daemon.
    let rendered = pyjson::parse_mapping_lone_surrogates(&answer)
        .ok()
        .and_then(|parsed| prepared.render(&config.harness, &parsed, &config.guard_home, deadline));
    Ok(answered_route(rendered, prepared, deadline))
}

pub(crate) fn run(python_argv: &[String]) -> i32 {
    let started = Instant::now();
    if python_argv.len() == 4 && python_argv[1] == "-I" && python_argv[2] != "-c" {
        return crate::bounded_hook_bridge_grok::run(python_argv, started);
    }
    if let Some(argument) = config_argument(python_argv)
        .filter(|argument| crate::bounded_hook_bridge_grok::names_grok(argument))
    {
        return crate::bounded_hook_bridge_grok::run_config(argument, started);
    }
    let frozen = frozen_launch(python_argv);
    let config =
        config_argument(python_argv).and_then(|argument| parse_launch_config(argument, frozen));
    let Some(config) = config else {
        return refuse_config(config_argument(python_argv), started);
    };
    let Some(deadline) = started.checked_add(config.timeout) else {
        return fail(&config.harness, DEFAULT_EVENT, false);
    };
    let Input::Read(raw) = read_hook_input(deadline) else {
        return fail(&config.harness, DEFAULT_EVENT, false);
    };
    emit(
        &config.harness,
        route_hook_from(&config, &raw, deadline, Some(python_argv)),
    )
}

#[cfg(all(test, unix))]
#[path = "bounded_hook_bridge_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "bounded_hook_bridge_frozen_tests.rs"]
mod frozen_tests;

#[cfg(all(test, unix))]
#[path = "bounded_hook_bridge_muse_tests.rs"]
mod muse_tests;

#[cfg(all(test, unix))]
#[path = "bounded_hook_bridge_qoder_tests.rs"]
mod qoder_tests;
