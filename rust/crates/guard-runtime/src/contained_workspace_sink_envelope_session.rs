//! One Linux session envelope: its directory, egress, hook socket, launch
//! and sync loop.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use guard_command::restricted_pytest::{ENVELOPE_HOOK_SOCKET, ENVELOPE_TRUST_DIR};
use serde_json::{json, Map, Value};

use super::Options;
use crate::contained_workspace_sink::paths::wire_path;
use crate::contained_workspace_sink::{
    egress, journal, native, path_text, unavailable, Arguments, Failure, Outcome,
    SANDBOX_UNAVAILABLE,
};

/// Sync this long after the last one even when no hook reported a call.
const QUIET: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(250);
/// One hook event is a single JSON line no longer than this.
const MAX_EVENT_BYTES: u64 = 1 << 20;
/// The hook events after which the upper layer is synced.
const SYNC_EVENTS: [&str; 4] = ["PostToolUse", "Stop", "SubagentStop", "SessionEnd"];
/// The variables the harness keeps from the launcher's environment.
const PASSED: [&str; 8] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TERM",
    "COLORTERM",
];
const SUN_PATH_LIMIT: usize = 104;

struct SessionDir {
    path: PathBuf,
    id: String,
    /// Kept when a change is still held in the upper layer.
    keep: bool,
}

impl SessionDir {
    fn create(guard_home: &Path) -> Outcome<Self> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| unavailable("session_id"))?;
        let id = hex::encode(bytes);
        let parent = guard_home
            .join(crate::codex_hook_bridge_direct::STATE_DIRECTORY)
            .join("envelope");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&parent)
            .map_err(|_| unavailable("session_directory"))?;
        let path = parent.join(&id);
        // Not recursive: an existing directory of that name is refused.
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(&path)
            .map_err(|_| unavailable("session_directory"))?;
        let path = path
            .canonicalize()
            .map_err(|_| unavailable("session_directory"))?;
        for name in ["upper", "work", "trust"] {
            builder
                .create(path.join(name))
                .map_err(|_| unavailable("session_directory"))?;
        }
        Ok(Self {
            path,
            id,
            keep: false,
        })
    }
}

impl Drop for SessionDir {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Serve the session's hook socket: each connection sends one hook event
/// as a JSON line and is answered with an empty object. The socket cannot
/// answer a review: the reply never carries a decision.
fn serve_hooks(socket: &Path, events: mpsc::Sender<()>) -> Outcome<()> {
    if socket.as_os_str().len() >= SUN_PATH_LIMIT {
        return Err(unavailable("hook_socket"));
    }
    let listener = UnixListener::bind(socket).map_err(|_| unavailable("hook_socket"))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| unavailable("hook_socket"))?;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut line = Vec::new();
            let read = BufReader::new((&stream).take(MAX_EVENT_BYTES)).read_until(b'\n', &mut line);
            if read.is_ok() && sync_event(&line) {
                let _ = events.send(());
            }
            let _ = stream.write_all(b"{}\n");
        }
    });
    Ok(())
}

/// `SIGINT` and `SIGTERM`, blocked in the calling thread and so in every
/// thread it starts, and taken on a thread of their own. Called before the
/// session starts any other thread, so neither signal can stop the launcher
/// before it forwards the signal to the harness and runs the final sync.
/// Once the harness runs, the signal thread passes each signal straight on,
/// so a stop never waits for a sync in progress.
fn take_stop_signals() -> Arc<StopSignals> {
    use nix::sys::signal::{SigSet, Signal};
    let received = Arc::new(StopSignals::default());
    let mut set = SigSet::empty();
    set.add(Signal::SIGINT);
    set.add(Signal::SIGTERM);
    if set.thread_block().is_ok() {
        let shared = Arc::clone(&received);
        let _ = std::thread::Builder::new()
            .name("envelope-signals".to_owned())
            .spawn(move || {
                while let Ok(signal) = set.wait() {
                    deliver(&shared, signal as i32);
                }
            });
    }
    received
}

/// Stop signals the launcher took, and the harness they go to.
#[derive(Default)]
struct StopSignals {
    /// A signal taken before the harness started, forwarded once it does.
    received: AtomicI32,
    /// The harness's process id while it runs, and 0 otherwise.
    child: AtomicI32,
}

/// Send `signal` to the running harness, or keep it for the harness about
/// to start.
fn deliver(stop: &StopSignals, signal: i32) {
    stop.received.store(signal, Ordering::SeqCst);
    let child = stop.child.load(Ordering::SeqCst);
    if let Ok(child) = u32::try_from(child) {
        if child > 0 {
            forward_stop(&stop.received, child);
        }
    }
}

/// Pass a stop signal the launcher received on to the harness.
///
/// `child` is the sandbox backend. Its own child is the sandbox's init,
/// which passes no signal on, and the backend ends on one and takes the
/// harness down with a kill. So the signal goes to every process below the
/// sandbox's init instead, as a terminal's stop goes to its whole
/// foreground group. Until the harness has started, the signal is kept for
/// the next attempt.
fn forward_stop(received: &AtomicI32, child: u32) {
    let signal = received.swap(0, Ordering::SeqCst);
    let (Ok(stop), Ok(pid)) = (
        nix::sys::signal::Signal::try_from(signal),
        i32::try_from(child),
    ) else {
        return;
    };
    let inside = below_init(pid);
    if inside.is_empty() {
        let _ = received.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
        return;
    }
    for pid in inside {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), stop);
    }
}

/// The processes two or more generations below `backend`.
fn below_init(backend: i32) -> Vec<i32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let parents: Vec<(i32, i32)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter_map(|pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            // The name in parentheses may hold spaces; the parent follows
            // the state after its closing parenthesis.
            let rest = &stat[stat.rfind(')')? + 1..];
            let parent = rest.split_whitespace().nth(1)?.parse().ok()?;
            Some((pid, parent))
        })
        .collect();
    let mut level: Vec<i32> = vec![backend];
    let mut found = Vec::new();
    for depth in 0.. {
        level = parents
            .iter()
            .filter(|(_, parent)| level.contains(parent))
            .map(|(pid, _)| *pid)
            .collect();
        if level.is_empty() {
            break;
        }
        if depth >= 1 {
            found.extend(&level);
        }
    }
    found
}

/// Whether a hook event is one after which the upper layer is synced.
fn sync_event(line: &[u8]) -> bool {
    serde_json::from_slice::<Value>(line)
        .ok()
        .and_then(|event| {
            event
                .get("hook_event_name")
                .and_then(Value::as_str)
                .map(|name| SYNC_EVENTS.contains(&name))
        })
        .unwrap_or(false)
}

#[derive(Clone, Copy, Default)]
struct Totals {
    held: usize,
    conflicts: usize,
    failed: usize,
    /// Changes left for a later sync, such as those below a held path.
    pending: usize,
}

fn listed(value: &Value, key: &str) -> Vec<PathBuf> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Check the upper layer, keep an undo copy of what passes, and apply it.
fn sync(base: &Value, workspace: &Path, keeper: &journal::Keeper) -> Outcome<Totals> {
    let checked = native("sync_session_overlay", base.clone())?;
    let applied = listed(&checked, "applied");
    let settled = if applied.is_empty() {
        checked
    } else {
        journal::keep_applied(keeper, workspace, &applied)?;
        let mut request = base.clone();
        request["apply"] = json!(applied);
        native("sync_session_overlay", request)?
    };
    Ok(Totals {
        held: listed(&settled, "held").len(),
        conflicts: listed(&settled, "conflicts").len(),
        failed: listed(&settled, "failed").len(),
        pending: listed(&settled, "pending").len(),
    })
}

/// The harness's environment: a few names from the launcher's, the egress
/// variables with the certificate files at their path inside, and the hook
/// socket.
fn environment(egress: Option<&egress::Egress>, trust: &Path) -> Outcome<Vec<(String, String)>> {
    let mut environment = std::collections::BTreeMap::new();
    for name in PASSED {
        if let Ok(value) = std::env::var(name) {
            environment.insert(name.to_owned(), value);
        }
    }
    if let Some(egress) = egress {
        egress
            .apply(trust, &mut environment)
            .map_err(|_| unavailable("trust_files"))?;
        let host = path_text(trust)?;
        for value in environment.values_mut() {
            if let Some(rest) = value.strip_prefix(&host) {
                *value = format!("{ENVELOPE_TRUST_DIR}{rest}");
            }
        }
    }
    environment.insert(
        "HOL_GUARD_ENVELOPE_HOOK_SOCKET".to_owned(),
        ENVELOPE_HOOK_SOCKET.to_owned(),
    );
    Ok(environment.into_iter().collect())
}

fn texts(paths: &[PathBuf]) -> Outcome<Vec<String>> {
    paths.iter().map(|path| path_text(path)).collect()
}

pub(super) fn run(options: &Options) -> Outcome<i32> {
    let start = |_| Failure::new(SANDBOX_UNAVAILABLE, "The session envelope could not start.");
    let workspace = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .map_err(start)?;
    let guard_home = std::fs::canonicalize(&options.guard_home).map_err(start)?;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|home| home.canonicalize().ok())
        .ok_or_else(|| unavailable("home"))?;
    let stop = take_stop_signals();
    let mut session = SessionDir::create(&guard_home)?;
    let arguments = Arguments {
        harness: options.harness.clone(),
        guard_home: guard_home.clone(),
        workspace: workspace.clone(),
        request_file: PathBuf::new(),
        request_sha256: String::new(),
        home: home.clone(),
    };
    let root = path_text(&workspace)?;
    let mut payload = Map::new();
    payload.insert("session_id".into(), Value::String(session.id.clone()));
    let egress = egress::open(&arguments, &payload, &root);
    let (sender, events) = mpsc::channel();
    let hook = session.path.join("h");
    serve_hooks(&hook, sender)?;
    let trust = session.path.join("trust");
    let mut request = json!({
        "backend_executable": "/usr/bin/bwrap",
        "workspace": root,
        "upper": path_text(&session.path.join("upper"))?,
        "work": path_text(&session.path.join("work"))?,
        "exec_roots": texts(&options.exec_roots)?,
        "state_dirs": texts(&options.state_dirs)?,
        "config_files": texts(&options.config_files)?,
        "hook_socket": path_text(&hook)?,
        "home": wire_path(&home),
        "guard_home": path_text(&guard_home)?,
        "command": options.command,
    });
    let route = egress.as_ref().and_then(|egress| {
        egress
            .linux_route(&session.path)
            .map(|route| (egress, route))
    });
    if let Some((_, route)) = &route {
        request["broker"] = route.clone();
        request["trust_dir"] = Value::String(path_text(&trust)?);
    }
    let argv: Vec<String> = serde_json::from_value(native("session_envelope_argv", request)?)
        .map_err(|_| unavailable("invalid_reply"))?;
    if argv.is_empty() {
        return Err(unavailable("invalid_reply"));
    }
    // The harness gets the proxy variables only when the relay is bound.
    let environment = environment(route.map(|(egress, _)| egress), &trust)?;
    let mut write_denials = Vec::new();
    if let Some(inside) = guard_command::contained_entry::guard_home_within(&workspace, &guard_home)
    {
        write_denials.push(wire_path(&inside));
    }
    // A path nothing synced that changed on the host after this moment was
    // changed by the host, so the sync never overwrites it.
    let started_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_nanos()).ok())
        .ok_or_else(|| unavailable("clock"))?;
    let base = json!({
        "started_ns": started_ns,
        "workspace": root,
        "upper": path_text(&session.path.join("upper"))?,
        "write_denials": write_denials,
        "record": path_text(&session.path.join("record.json"))?,
    });
    let keeper = journal::Keeper::open(&guard_home, &session.id)?;
    // The launcher takes the blocked stop signals back before it starts the
    // backend, which would otherwise inherit them blocked.
    let launcher = std::env::current_exe().map_err(start)?;
    let mut child = Command::new(launcher)
        .arg(crate::contained_workspace_sink::LAUNCH_COMMAND)
        .arg(crate::contained_workspace_sink::process::HOST_STEP)
        .args(&argv)
        .env_clear()
        .envs(environment)
        .current_dir(&workspace)
        .spawn()
        .map_err(start)?;
    stop.child
        .store(i32::try_from(child.id()).unwrap_or(0), Ordering::SeqCst);
    let mut last = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(start)? {
            stop.child.store(0, Ordering::SeqCst);
            break status;
        }
        // A signal taken before the harness started; the harness stops on
        // its own and the final sync still runs.
        forward_stop(&stop.received, child.id());
        let reported = events.recv_timeout(POLL).is_ok();
        if reported || last.elapsed() >= QUIET {
            while events.try_recv().is_ok() {}
            // A failed sync leaves every change in the upper layer; the
            // next one, or the final one, tries again.
            let _ = sync(&base, &workspace, &keeper);
            last = Instant::now();
        }
    };
    // Only the final sync's own count is reported; an earlier one is stale.
    match sync(&base, &workspace, &keeper) {
        Ok(totals) => {
            let waiting = totals.held + totals.conflicts + totals.failed + totals.pending;
            if waiting > 0 {
                session.keep = true;
                eprintln!(
                    "hol-guard sandbox: {waiting} change(s) from the session were not applied \
                     to the workspace; the session directory keeps them under the Guard home."
                );
            }
        }
        Err(_) => {
            session.keep = true;
            eprintln!(
                "hol-guard sandbox: the final sync of the session failed; the session directory \
                 keeps every change not yet applied under the Guard home."
            );
        }
    }
    use std::os::unix::process::ExitStatusExt;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

#[cfg(test)]
#[path = "contained_workspace_sink_envelope_session_tests.rs"]
mod tests;
