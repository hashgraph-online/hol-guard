//! The process Claude Code starts for a hook.
//!
//! Claude Code lets a tool call run when its `PreToolUse` hook crashes, times
//! out or prints something it cannot read. For that event this process runs
//! the bridge as a child of itself (`hook_supervisor`) and, when the child
//! gives no usable answer in time, denies the call. Under Watch it never
//! denies. Every other event is answered here, as before.
//!
//! On macOS and Linux the installed `PreToolUse` command also runs this
//! process under `claude_hook_fail_closed`, which stops the call when this
//! process is itself killed or missing. On Windows such a call goes through.

use std::io;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::claude_hook_bridge::{parse_config, respond, BRIDGE_MARKER};
use crate::claude_hook_bridge_harness::{current_cursor_run, CursorRun};
use crate::claude_hook_bridge_input::read_hook_input;
use crate::claude_hook_bridge_render::{degraded, event_name, DEFAULT_EVENT};
use crate::claude_hook_bridge_url::state_path_for_query;
use crate::claude_hook_fail_closed::GUARDED;
use crate::hook_supervisor::{
    exit_when_the_supervisor_goes, framed, own_command, read_framed, supervise, write_stdout,
    Failure, CHILD_FLAG,
};
use crate::hook_watch_posture::harness_in_watch;

const BRIDGE_COMMAND: &str = "claude-hook-bridge";
const UNFINISHED: &str = "the hook did not finish its check";
/// Claude Code gives the `PreToolUse` hook 30 s. The bridge's own deadline is
/// 20 s, so it answers for itself first; the shell guard may spend 5 s before
/// this process starts and 1 s after it.
pub(crate) const CLAUDE_LIMIT: Duration = Duration::from_secs(22);
/// Cursor runs the same hook under its own, shorter timeout; the bridge then
/// answers within 8 s.
pub(crate) const CURSOR_LIMIT: Duration = Duration::from_secs(9);
/// More than the largest input the bridge takes, with every byte replaced.
const MAX_FRAMED_INPUT_BYTES: usize = 4 * 1024 * 1024;

/// `claude-hook-bridge HOL_GUARD_CLAUDE_DAEMON_HOOK <config>`: always exits
/// zero; the decision travels in the hook JSON.
pub(crate) fn run(config_text: &str) -> Result<(), String> {
    let started = Instant::now();
    let cursor = current_cursor_run();
    let guarded = std::env::var_os(GUARDED).is_some();
    let limit = limit(cursor.is_some());
    let allow_unshown_drop = cursor.is_none();
    let read = move || read_hook_input(&mut io::stdin().lock(), allow_unshown_drop);
    let input = if guarded {
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || send.send(read()));
        receive.recv_timeout(limit).ok()
    } else {
        Some(read())
    };
    let answer = match input {
        Some(input) => answer(config_text, input, cursor, started, limit),
        None => Some(unfinished(config_text, "{}", cursor.is_some())),
    };
    // The shell guard takes silence for a hook that failed.
    if let Some(answer) = answer.or_else(|| guarded.then(|| "{}".to_owned())) {
        write_stdout(&answer);
    }
    Ok(())
}

/// The bridge itself, as the child of [`run`].
pub(crate) fn run_child(config_text: &str) -> Result<(), String> {
    let started = Instant::now();
    let input = read_framed(&mut io::stdin().lock(), MAX_FRAMED_INPUT_BYTES)
        .map_err(|error| error.kind().to_string())?;
    exit_when_the_supervisor_goes();
    let body = String::from_utf8_lossy(&input).into_owned();
    if let Some(answer) = respond(config_text, (body, false), current_cursor_run(), started) {
        write_stdout(&answer);
    }
    Ok(())
}

pub(crate) fn limit(cursor: bool) -> Duration {
    if cursor {
        CURSOR_LIMIT
    } else {
        CLAUDE_LIMIT
    }
}

fn answer(
    config_text: &str,
    input: (String, bool),
    cursor: Option<CursorRun>,
    started: Instant,
    limit: Duration,
) -> Option<String> {
    if supervised(config_text, &input) {
        if let Some(mut command) = own_command() {
            command.args([BRIDGE_COMMAND, CHILD_FLAG, BRIDGE_MARKER, config_text]);
            let left = limit.saturating_sub(started.elapsed());
            match supervise(command, framed(input.0.as_bytes()), left) {
                Ok(answer) if answer.usable(false) => return Some(answer.stdout),
                // No second process: answer in this one.
                Err(Failure::Spawn) => {}
                _ => return Some(unfinished(config_text, &input.0, cursor.is_some())),
            }
        }
    }
    respond(config_text, input, cursor, started)
}

/// Whether the hook can stop a tool call and has more to do than refuse.
fn supervised(config_text: &str, (body, oversized): &(String, bool)) -> bool {
    !cfg!(windows)
        && !oversized
        && event_name(body).name == DEFAULT_EVENT
        && parse_config(config_text).is_some()
}

/// The answer for a bridge that gave none: a denial, or no objection when the
/// signed posture proves that the harness is in Watch.
fn unfinished(config_text: &str, body: &str, cursor: bool) -> String {
    let harness = if cursor { "cursor" } else { "claude-code" };
    let watched = parse_config(config_text)
        .and_then(|config| state_path_for_query(&config.state_path, &config.query).ok())
        .is_some_and(|state| {
            state
                .parent()
                .is_some_and(|home: &Path| harness_in_watch(home, harness))
        });
    if watched {
        "{}".to_owned()
    } else {
        degraded(UNFINISHED, body)
    }
}

#[cfg(all(test, unix))]
#[path = "claude_hook_bridge_supervisor_tests.rs"]
mod tests;
