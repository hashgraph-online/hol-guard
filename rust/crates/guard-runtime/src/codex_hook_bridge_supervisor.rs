//! Codex lets a tool call run when its hook times out, crashes or prints
//! something it cannot read. So the hook Codex starts is a small supervisor:
//! it runs the bridge as a child of itself and, when the child gives no usable
//! answer in time, denies the call. Under Watch it never denies.
//!
//! On macOS and Linux the two hooks that can stop a call also run this
//! supervisor under `codex_hook_fail_closed`, which stops the call when the
//! supervisor is itself killed or missing. On Windows such a call still goes
//! through.
//!
//! The child exits when the supervisor is gone (`hook_supervisor`), so no
//! bridge is left to spend an approval nobody is waiting for.

use std::io::{self, BufRead, Read};
#[cfg(all(test, unix))]
use std::process::Command;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{
    bounded_hook_input, desktop, guard_home, parse_config, request_timeout_seconds, run_bridge,
    BridgeConfig, Prepared, MAX_HOOK_INPUT_BYTES,
};
use crate::codex_hook_response::{
    fail_closed_with, is_permission_request, runtime_hook_event_name, unavailable, PRE_TOOL_USE,
};
#[cfg(all(test, unix))]
use crate::hook_supervisor::Answer;
use crate::hook_supervisor::{
    self, exit_when_the_supervisor_goes, framed, own_command, supervise, Failure, CHILD_FLAG,
};
use crate::hook_watch_posture::harness_in_watch;
use crate::pyjson::{self, PyVal};

pub(super) use crate::hook_supervisor::write_stdout;

pub(super) const UNFINISHED_REASON: &str = "HOL Guard could not finish reviewing this action, \
so it did not run it. Retry in a few seconds.";
/// The most the supervisor takes off the bridge's budget for its own answer.
const ANSWER_MARGIN: Duration = Duration::from_secs(3);
const PERMISSION_REQUEST: &str = "PermissionRequest";

/// A registered hook is supervised; the child it starts is the bridge.
pub(super) fn entry(argv: &[String]) -> i32 {
    match argv.split_first() {
        Some((flag, rest)) if flag == CHILD_FLAG => {
            let input = read_framed(&mut io::stdin().lock());
            exit_when_the_supervisor_goes();
            run_bridge(rest, input)
        }
        _ => run(argv),
    }
}

/// The hook input, up to one byte past the limit so that excess is seen.
fn read_input() -> io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_HOOK_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut raw)?;
    Ok(raw)
}

/// The input as the supervisor sends it.
pub(super) fn read_framed(source: &mut impl BufRead) -> io::Result<Vec<u8>> {
    hook_supervisor::read_framed(source, MAX_HOOK_INPUT_BYTES + 1)
}

/// The bridge's answer when the daemon gave no verdict.
pub(super) fn no_verdict(config: &BridgeConfig, prepared: &Prepared) -> String {
    unless_watch(config, unavailable(&prepared.event_name))
}

/// `deny`, or no objection when the signed posture proves Codex is in Watch.
pub(super) fn unless_watch(config: &BridgeConfig, deny: String) -> String {
    match guard_home(&config.state_path) {
        Some(home) if harness_in_watch(&home, "codex") => "{}".to_owned(),
        _ => deny,
    }
}

/// How long the supervisor waits for the bridge inside `timeout`.
pub(super) fn child_limit(timeout: Duration) -> Duration {
    timeout.saturating_sub(ANSWER_MARGIN.min(timeout / 4))
}

/// The supervisor's limit for a hook of `event_name`.
pub(super) fn event_limit(event_name: &str, hook_timeouts: &[(String, i64)]) -> Duration {
    let seconds = request_timeout_seconds(event_name, hook_timeouts);
    child_limit(Duration::from_secs(seconds.unsigned_abs()))
}

/// The limit while the event is still unread: the shortest of those that can
/// stop a call.
pub(super) fn input_limit(hook_timeouts: &[(String, i64)]) -> Duration {
    event_limit(PRE_TOOL_USE, hook_timeouts).min(event_limit(PERMISSION_REQUEST, hook_timeouts))
}

/// The exit code Codex sees for one registered hook.
fn run(argv: &[String]) -> i32 {
    let started = Instant::now();
    let (lane, python_argv) = desktop::split_lane(argv);
    let Some(config) = python_argv
        .last()
        .and_then(|argument| parse_config(argument))
    else {
        return run_bridge(argv, read_input());
    };
    let limit = input_limit(&config.hook_timeouts);
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || send.send(read_input()));
    let Ok(input) = receive.recv_timeout(limit) else {
        return refuse(&config, PRE_TOOL_USE, "codex_hook_input_timeout");
    };
    let Some(event_name) = input.as_ref().ok().and_then(|raw| stopping_event(raw)) else {
        return run_bridge(argv, input);
    };
    let limit = event_limit(&event_name, &config.hook_timeouts);
    let Some(mut command) = own_command() else {
        return run_within(
            config,
            event_name,
            limit.saturating_sub(started.elapsed()),
            || run_bridge(argv, input),
        );
    };
    command
        .arg(super::BRIDGE_COMMAND)
        .arg(CHILD_FLAG)
        .args(argv);
    let sent = framed(input.as_deref().unwrap_or_default());
    match supervise(command, sent, limit.saturating_sub(started.elapsed())) {
        Ok(answer) if answer.usable(lane.is_desktop()) => {
            write_stdout(&answer.stdout);
            answer.code
        }
        Ok(_) => refuse(&config, &event_name, "codex_hook_child_failed"),
        Err(Failure::Spawn) => run_within(
            config,
            event_name,
            limit.saturating_sub(started.elapsed()),
            || run_bridge(argv, input),
        ),
        Err(Failure::Timeout) => refuse(&config, &event_name, "codex_hook_child_timeout"),
    }
}

/// Run the bridge in this process when it cannot have its own, and still
/// answer for it at the limit.
fn run_within(
    config: BridgeConfig,
    event_name: String,
    limit: Duration,
    bridge: impl FnOnce() -> i32,
) -> i32 {
    const CAUSE: &str = "codex_hook_in_process_timeout";
    let shared = Arc::new((config, event_name));
    let timed = Arc::clone(&shared);
    let timer = std::thread::Builder::new().spawn(move || {
        std::thread::sleep(limit);
        // When the bridge answered first, its own exit follows.
        if answer_refusal(&timed.0, &timed.1) {
            desktop::write_failure_cause(CAUSE);
            std::process::exit(0);
        }
    });
    if timer.is_err() {
        return refuse(&shared.0, &shared.1, CAUSE);
    }
    bridge()
}

/// The event name of a hook whose answer can stop a tool call.
fn stopping_event(raw: &[u8]) -> Option<String> {
    let text = bounded_hook_input(raw)?;
    let parsed = pyjson::parse_mapping_lone_surrogates(&text).ok()?;
    let PyVal::Dict(entries) = parsed.value else {
        return None;
    };
    let event = runtime_hook_event_name(&entries);
    (event == PRE_TOOL_USE || is_permission_request(&event)).then_some(event)
}

fn refuse(config: &BridgeConfig, event_name: &str, cause: &str) -> i32 {
    answer_refusal(config, event_name);
    desktop::write_failure_cause(cause);
    0
}

fn answer_refusal(config: &BridgeConfig, event_name: &str) -> bool {
    let deny = fail_closed_with(event_name, UNFINISHED_REASON);
    write_stdout(&unless_watch(config, deny))
}

#[cfg(all(test, unix))]
#[path = "codex_hook_bridge_supervisor_tests.rs"]
mod tests;
