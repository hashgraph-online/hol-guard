//! Count what the box denied each contained run, without keeping any path.
//!
//! On macOS a Seatbelt denial goes to the unified log and nowhere else. The
//! workspace profile names its run in every deny rule (see
//! `guard_command::restricted_pytest::is_denial_tag`), so each denial entry
//! ends with a `guard-run:<run id>` line. The resident runs one long-lived
//! `log stream` filtered to those entries and keeps, per run, how many
//! denials it saw, sorted by operation class and path class. A stream started
//! per run would miss the denials of its first moments, so the stream belongs
//! to the resident, which outlives every run.
//!
//! What is kept is a count and small tallies of fixed class names. The
//! operation and target a denial names are read, classified and dropped; no
//! path, process name or pid is stored. A network denial is also counted by
//! the client that made it, one of a fixed list of common network clients or
//! `other`, so a tool that ignores the box's proxy settings can be named
//! without naming the user's own programs. `/dev/dtracehelper`, which every
//! process touches at start-up, is not counted.
//!
//! A run is only reported as captured when the stream was listening before
//! the run started, is still listening and has dropped no run's tally since,
//! so a run whose denials may have gone unseen reports capture `unavailable`
//! rather than a count of zero.
//! Linux has no equivalent log for the bubblewrap box, so every Linux run
//! reports `unavailable`.
//!
//! The resident stops the stream when it is asked to stop (see
//! `daemon_edge_exit_records::record_termination`). A resident that dies
//! without that leaves it running, because macOS has no parent death signal;
//! the orphan ends on the next denial it would have written, when its write
//! to the closed pipe fails.

// The log stream that feeds the parser exists only on macOS; elsewhere the
// parser and tallies are reached from the unit tests alone.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

#[cfg(unix)]
use guard_command::restricted_pytest::{is_denial_tag, DENIAL_TAG_PREFIX};

/// Windows has no workspace box and so no tagged denial: nothing matches.
#[cfg(not(unix))]
const DENIAL_TAG_PREFIX: &str = "guard-run:";
#[cfg(not(unix))]
fn is_denial_tag(_tag: &str) -> bool {
    false
}

pub(crate) const CAPTURE_MACOS: &str = "macos_sandbox_log";
pub(crate) const CAPTURE_UNAVAILABLE: &str = "unavailable";
/// The most runs whose tallies are kept; the oldest is dropped first.
const MAX_RUNS: usize = 1024;
/// The longest log line read. A longer one is skipped.
#[cfg(target_os = "macos")]
const MAX_LINE_BYTES: u64 = 64 * 1024;
/// How long after a failed or ended stream another is tried.
#[cfg(target_os = "macos")]
const RESTART_AFTER: Duration = Duration::from_secs(60);
#[cfg(target_os = "macos")]
const PREDICATE: &str = "sender == \"Sandbox\" AND eventMessage CONTAINS \"guard-run:\"";
/// Written for every process at start-up; never a sign of a blocked action.
const START_UP_NOISE: &str = "/dev/dtracehelper";

/// What the collector saw for one run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Denials {
    pub(crate) count: u64,
    pub(crate) by_operation: BTreeMap<&'static str, u64>,
    pub(crate) by_path: BTreeMap<&'static str, u64>,
    /// Network denials only, by `network_client`.
    pub(crate) network_by_client: BTreeMap<&'static str, u64>,
}

/// How a run's denials were captured, and what was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Capture {
    pub(crate) source: &'static str,
    /// `None` when the source is `unavailable`.
    pub(crate) denials: Option<Denials>,
}

impl Capture {
    /// No count: some of the run's denials may have gone unseen.
    pub(crate) fn unavailable() -> Self {
        Self {
            source: CAPTURE_UNAVAILABLE,
            denials: None,
        }
    }
}

#[derive(Default)]
struct State {
    /// Unix milliseconds the current stream started listening, while it is.
    listening_since: Option<u64>,
    #[cfg(target_os = "macos")]
    starting: bool,
    #[cfg(target_os = "macos")]
    last_attempt: Option<Instant>,
    runs: HashMap<String, Denials>,
    order: VecDeque<String>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(Mutex::default)
}

/// One denial, classified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Denial {
    pub(crate) run_id: String,
    pub(crate) count: u64,
    pub(crate) operation: &'static str,
    pub(crate) path: &'static str,
    /// `Some` for a network denial: the client that made the connection.
    pub(crate) client: Option<&'static str>,
}

/// Read one unified-log message. `None` when it is not a tagged denial or is
/// start-up noise.
pub(crate) fn parse_message(message: &str, home: Option<&str>) -> Option<Denial> {
    let mut lines = message.lines();
    let first = lines.next()?.strip_prefix("Sandbox: ")?;
    let run_id = lines
        .rfind(|line| is_denial_tag(line.trim()))?
        .trim()
        .strip_prefix(DENIAL_TAG_PREFIX)?
        .to_owned();
    let (process, rest) = first.split_once(" deny(")?;
    let (count, rest) = rest.split_once(") ")?;
    let count: u64 = count.parse().ok().filter(|count| *count > 0)?;
    let (operation, target) = rest.split_once(' ').unwrap_or((rest, ""));
    if target == START_UP_NOISE {
        return None;
    }
    let operation = operation_class(operation);
    Some(Denial {
        run_id,
        count,
        operation,
        path: path_class(operation, target, home),
        client: (operation == "network").then(|| network_client(process)),
    })
}

/// Network clients named by their own name; every other process is `other`.
/// A proxy-aware client that still reached for the network directly is
/// usually one of these.
const NETWORK_CLIENTS: &[&str] = &[
    "bun", "cargo", "curl", "deno", "dotnet", "git", "go", "java", "node", "npm", "perl", "php",
    "pip", "python", "ruby", "ssh", "uv", "wget",
];

/// The fixed name of the process a Seatbelt denial names as `name(pid)`.
/// Versioned interpreters (`python3.12`) and Git's remote helpers
/// (`git-remote-https`) take their family's name.
pub(crate) fn network_client(process: &str) -> &'static str {
    let name = process
        .rsplit_once('(')
        .map_or(process, |(name, _)| name)
        .trim();
    let family = name
        .strip_prefix("git-remote-")
        .map(|_| "git")
        .unwrap_or_else(|| name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'));
    NETWORK_CLIENTS
        .iter()
        .find(|client| **client == family)
        .copied()
        .unwrap_or("other")
}

/// The class a Seatbelt operation name falls in.
pub(crate) fn operation_class(operation: &str) -> &'static str {
    let starts = |prefix: &str| operation.starts_with(prefix);
    if starts("file-read") {
        "file-read"
    } else if starts("file-write") || operation == "file-link" {
        "file-write"
    } else if starts("process-exec") {
        "process-exec"
    } else if starts("process") {
        "process"
    } else if starts("network") || starts("system-socket") {
        "network"
    } else if starts("mach") {
        "mach"
    } else if starts("ipc") {
        "ipc"
    } else if starts("sysctl") {
        "sysctl"
    } else if starts("iokit") {
        "iokit"
    } else if operation == "signal" {
        "signal"
    } else if operation == "pseudo-tty" {
        "pty"
    } else {
        "other"
    }
}

/// The class of what a denial targeted. Only file and exec denials name a
/// path; the rest are classed by their operation alone.
pub(crate) fn path_class(operation: &str, target: &str, home: Option<&str>) -> &'static str {
    match operation {
        "file-read" | "file-write" | "process-exec" => {}
        "network" => return "network",
        _ => return "none",
    }
    if !target.starts_with('/') {
        return "other";
    }
    let under = |root: &str| target.starts_with(root);
    if target.contains("/.git/") || target.ends_with("/.git") {
        "git-metadata"
    } else if under("/dev/") {
        "device"
    } else if [
        "/private/tmp/",
        "/tmp/",
        "/private/var/folders/",
        "/var/folders/",
    ]
    .into_iter()
    .any(under)
    {
        "temp"
    } else if home.is_some_and(|home| {
        !home.is_empty()
            && target
                .strip_prefix(home)
                .is_some_and(|rest| rest.starts_with('/'))
    }) {
        "home"
    } else if [
        "/System/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/Library/",
        "/opt/",
        "/Applications/",
        "/private/etc/",
        "/etc/",
        "/private/var/",
        "/var/",
    ]
    .into_iter()
    .any(under)
    {
        "system"
    } else {
        "other"
    }
}

/// Add one denial to its run's tally, dropping the oldest run when full.
pub(crate) fn note(denial: Denial) {
    let mut state = state().lock().unwrap_or_else(|e| e.into_inner());
    note_in(&mut state, denial, now_ms());
}

/// A dropped tally cannot be told from a run that saw nothing, so dropping
/// one moves the moment the tallies are complete from to `now_ms`: every run
/// that started before then reports `unavailable`, never a lost zero.
fn note_in(state: &mut State, denial: Denial, now_ms: u64) {
    if !state.runs.contains_key(&denial.run_id) {
        while state.order.len() >= MAX_RUNS {
            if let Some(oldest) = state.order.pop_front() {
                state.runs.remove(&oldest);
                state.listening_since = state.listening_since.map(|since| since.max(now_ms));
            }
        }
        state.order.push_back(denial.run_id.clone());
    }
    let tally = state.runs.entry(denial.run_id).or_default();
    tally.count = tally.count.saturating_add(denial.count);
    let add = |map: &mut BTreeMap<&'static str, u64>, key| {
        let value = map.entry(key).or_insert(0);
        *value = value.saturating_add(denial.count);
    };
    add(&mut tally.by_operation, denial.operation);
    add(&mut tally.by_path, denial.path);
    if let Some(client) = denial.client {
        add(&mut tally.network_by_client, client);
    }
}

/// The capture for `run_id`, a run that started at `started_ms` (Unix
/// milliseconds). Reading does not remove the tally: a record the writer
/// refuses is read again on the next drain.
pub(crate) fn capture(run_id: &str, started_ms: u64) -> Capture {
    let state = state().lock().unwrap_or_else(|e| e.into_inner());
    capture_in(&state, run_id, started_ms)
}

fn capture_in(state: &State, run_id: &str, started_ms: u64) -> Capture {
    match state.listening_since {
        Some(since) if since <= started_ms => Capture {
            source: CAPTURE_MACOS,
            denials: Some(state.runs.get(run_id).cloned().unwrap_or_default()),
        },
        _ => Capture::unavailable(),
    }
}

/// Start the stream if it is not running and was not tried in the last
/// minute. Never blocks; a no-op off macOS.
pub(crate) fn ensure_started() {
    #[cfg(target_os = "macos")]
    {
        // Unit tests drain runs too; they never start a real stream.
        if cfg!(test) {
            return;
        }
        {
            let mut held = state().lock().unwrap_or_else(|e| e.into_inner());
            if held.starting || held.listening_since.is_some() {
                return;
            }
            if held
                .last_attempt
                .is_some_and(|last| last.elapsed() < RESTART_AFTER)
            {
                return;
            }
            held.starting = true;
            held.last_attempt = Some(Instant::now());
        }
        let spawned = std::thread::Builder::new()
            .name("guard-denial-collector".to_owned())
            .spawn(stream::run);
        if spawned.is_err() {
            state().lock().unwrap_or_else(|e| e.into_inner()).starting = false;
        }
    }
}

/// Stop the running stream, if any. Called as the resident exits; a no-op
/// off macOS.
pub(crate) fn stop() {
    #[cfg(target_os = "macos")]
    stream::stop();
}

#[cfg(target_os = "macos")]
mod stream {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicI32, Ordering};

    use super::{note, parse_message, state, MAX_LINE_BYTES, PREDICATE};

    /// The running stream's pid, or 0. Cleared before the child is reaped, so
    /// `stop` never signals a reused pid.
    static CHILD: AtomicI32 = AtomicI32::new(0);

    pub(super) fn stop() {
        let pid = CHILD.swap(0, Ordering::SeqCst);
        if pid > 0 {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGTERM,
            );
        }
    }

    /// Run one `log stream` until it ends, then mark the collector stopped.
    pub(super) fn run() {
        let child = Command::new("/usr/bin/log")
            .args(["stream", "--style", "ndjson", "--predicate", PREDICATE])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut child = match child {
            Ok(child) => child,
            Err(_) => {
                stopped();
                return;
            }
        };
        CHILD.store(i32::try_from(child.id()).unwrap_or(0), Ordering::SeqCst);
        let home = std::env::var("HOME").ok();
        if let Some(stdout) = child.stdout.take() {
            read(BufReader::new(stdout), home.as_deref());
        }
        let _ = child.kill();
        CHILD.store(0, Ordering::SeqCst);
        let _ = child.wait();
        stopped();
    }

    pub(super) fn read(mut reader: impl BufRead, home: Option<&str>) {
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = reader
                .by_ref()
                .take(MAX_LINE_BYTES)
                .read_until(b'\n', &mut line);
            match read {
                Ok(0) | Err(_) => return,
                Ok(_) if !line.ends_with(b"\n") && line.len() as u64 >= MAX_LINE_BYTES => {
                    // Too long: skip to the end of the line.
                    let mut rest = Vec::new();
                    if reader.read_until(b'\n', &mut rest).is_err() {
                        return;
                    }
                }
                Ok(_) => handle(&line, home),
            }
        }
    }

    fn handle(line: &[u8], home: Option<&str>) {
        if !line.starts_with(b"{") {
            // `log` prints one header line once its filter is in place.
            let mut state = state().lock().unwrap_or_else(|e| e.into_inner());
            if state.starting {
                state.starting = false;
                state.listening_since = Some(super::now_ms());
            }
            return;
        }
        let Ok(entry) = serde_json::from_slice::<serde_json::Value>(line) else {
            return;
        };
        if let Some(denial) = entry
            .get("eventMessage")
            .and_then(serde_json::Value::as_str)
            .and_then(|message| parse_message(message, home))
        {
            note(denial);
        }
    }

    fn stopped() {
        let mut state = state().lock().unwrap_or_else(|e| e.into_inner());
        state.starting = false;
        state.listening_since = None;
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(all(test, unix))]
#[path = "contained_denial_collector_tests.rs"]
mod tests;
