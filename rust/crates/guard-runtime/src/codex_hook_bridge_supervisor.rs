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
//! The child reads its input by length from a pipe the supervisor then keeps
//! open. The pipe closing means the supervisor is gone, and the child exits, so
//! no bridge is left to spend an approval nobody is waiting for.

use std::io::{self, BufRead, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{
    bounded_hook_input, desktop, guard_home, parse_config, request_timeout_seconds, run_bridge,
    BridgeConfig, Prepared, MAX_HOOK_INPUT_BYTES,
};
use crate::codex_hook_response::{
    fail_closed_with, is_permission_request, runtime_hook_event_name, unavailable, PRE_TOOL_USE,
};
use crate::hook_watch_posture::harness_in_watch;
use crate::pyjson::{self, PyVal};

/// Put before the hook's own arguments to run the bridge itself.
pub(super) const CHILD_FLAG: &str = "--supervised-child";
pub(super) const UNFINISHED_REASON: &str = "HOL Guard could not finish reviewing this action, \
so it did not run it. Retry in a few seconds.";
/// The most the supervisor takes off the bridge's budget for its own answer.
const ANSWER_MARGIN: Duration = Duration::from_secs(3);
const MAX_ANSWER_BYTES: usize = 4 * 1024 * 1024;
/// How long output may trail a child that already exited.
const TRAILING_OUTPUT: Duration = Duration::from_millis(200);
const POLL: Duration = Duration::from_millis(10);
const PERMISSION_REQUEST: &str = "PermissionRequest";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

/// The input as the supervisor sends it: its length on one line, then it.
pub(super) fn read_framed(source: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut header = String::new();
    source.read_line(&mut header)?;
    let length = header
        .trim_end()
        .parse::<usize>()
        .ok()
        .filter(|length| *length <= MAX_HOOK_INPUT_BYTES + 1)
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut raw = vec![0; length];
    source.read_exact(&mut raw)?;
    Ok(raw)
}

pub(super) fn framed(input: &[u8]) -> Vec<u8> {
    let mut sent = format!("{}\n", input.len()).into_bytes();
    sent.extend_from_slice(input);
    sent
}

/// Nothing follows the input, so this read ends only when the pipe closes.
fn exit_when_the_supervisor_goes() {
    std::thread::spawn(|| {
        let _ = io::stdin().read(&mut [0]);
        std::process::exit(1);
    });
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

/// Print this process's one answer. False when it was already given, so two
/// threads can never print two.
pub(super) fn write_stdout(text: &str) -> bool {
    static ANSWERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if ANSWERED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return false;
    }
    let mut stdout = io::stdout().lock();
    let _ = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush());
    true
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

/// This binary. Linux names the running image, which an update cannot swap.
fn own_command() -> Option<Command> {
    if cfg!(target_os = "linux") {
        return Some(Command::new("/proc/self/exe"));
    }
    std::env::current_exe().ok().map(Command::new)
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

#[derive(Debug, PartialEq)]
pub(super) struct Answer {
    pub(super) stdout: String,
    pub(super) code: i32,
}

impl Answer {
    /// Whether Codex would read this as what the bridge meant. The Desktop
    /// probe answers a refusal with exit code 1.
    pub(super) fn usable(&self, desktop_lane: bool) -> bool {
        let object = || pyjson::parse_mapping_lone_surrogates(&self.stdout).is_ok();
        match self.code {
            // The bridge always prints an object, so silence is a lost answer.
            0 => object(),
            1 => desktop_lane && object(),
            _ => false,
        }
    }
}

#[derive(Debug, PartialEq)]
pub(super) enum Failure {
    Spawn,
    Timeout,
}

/// Run `command` with `input` and collect what it prints within `limit`. A
/// child ended by a signal reports the exit code -1.
pub(super) fn supervise(
    mut command: Command,
    input: Vec<u8>,
    limit: Duration,
) -> Result<Answer, Failure> {
    let deadline = Instant::now() + limit;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // A hook with no console must not open one for its child.
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| Failure::Spawn)?;
    // The handle keeps the pipe it returns open until this function ends.
    let _writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
            stdin
        })
    });
    let chunks = read_in_background(child.stdout.take());
    let mut bytes = Vec::new();
    let mut open = true;
    let mut exited_at = None;
    loop {
        if open {
            match chunks.recv_timeout(POLL) {
                Ok(chunk) => bytes.extend_from_slice(&chunk),
                Err(RecvTimeoutError::Disconnected) => open = false,
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
        let status = child.try_wait().ok().flatten();
        if let Some(status) = status {
            // A process the child left behind may hold the pipe open.
            let exited_at = *exited_at.get_or_insert_with(Instant::now);
            if !open || exited_at.elapsed() >= TRAILING_OUTPUT {
                return Ok(Answer {
                    stdout: String::from_utf8_lossy(&bytes).into_owned(),
                    code: status.code().unwrap_or(-1),
                });
            }
        } else if !open {
            std::thread::sleep(Duration::from_micros(200));
        }
        if Instant::now() >= deadline || bytes.len() > MAX_ANSWER_BYTES {
            end(&mut child);
            return Err(Failure::Timeout);
        }
    }
}

fn read_in_background(stdout: Option<impl Read + Send + 'static>) -> mpsc::Receiver<Vec<u8>> {
    let (send, receive) = mpsc::channel();
    if let Some(mut stdout) = stdout {
        std::thread::spawn(move || {
            let mut chunk = [0_u8; 8192];
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(count) => {
                        if send.send(chunk[..count].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });
    }
    receive
}

fn end(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(all(test, unix))]
#[path = "codex_hook_bridge_supervisor_tests.rs"]
mod tests;
