//! One Linux session envelope: its directory, egress, hook socket, launch
//! and sync loop.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[cfg(test)]
use guard_command::restricted_pytest::ENVELOPE_HOOK_SOCKET;
use serde_json::{json, Map, Value};

use super::conformance;
#[cfg(test)]
use super::signals::deliver;
use super::signals::{forward_stop, take_stop_signals, StopSignals};
use super::{environment, Options};
use crate::contained_workspace_sink::paths::wire_path;
use crate::contained_workspace_sink::{
    egress, journal, native, path_text, unavailable, Arguments, Failure, Outcome,
    SANDBOX_UNAVAILABLE,
};
#[cfg(test)]
use std::sync::atomic::AtomicI32;

#[path = "contained_workspace_sink_envelope_sync_reply.rs"]
mod sync_reply;
use sync_reply::SyncProgress;

/// Sync this long after the last one even when no hook reported a call.
const QUIET: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(250);
/// One hook event is a single JSON line no longer than this.
const MAX_EVENT_BYTES: u64 = 1 << 20;
/// The hook events after which the upper layer is synced.
const SYNC_EVENTS: [&str; 4] = ["PostToolUse", "Stop", "SubagentStop", "SessionEnd"];
/// The variables the harness keeps from the launcher's environment.
pub(super) const PASSED: [&str; 8] = [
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

pub(super) struct SessionDir {
    pub(super) path: PathBuf,
    pub(super) id: String,
    /// Kept when a change is still held in the upper layer.
    pub(super) keep: bool,
}

impl SessionDir {
    fn create(guard_home: &Path) -> Outcome<Self> {
        Self::create_in(
            &guard_home
                .join(crate::codex_hook_bridge_direct::STATE_DIRECTORY)
                .join("envelope"),
        )
    }

    /// A new session directory below `parent`, with its upper, work and
    /// trust directories.
    pub(super) fn create_in(parent: &Path) -> Outcome<Self> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| unavailable("session_id"))?;
        let id = hex::encode(bytes);
        let parent = parent.to_path_buf();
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
pub(super) fn serve_hooks(socket: &Path, events: mpsc::Sender<()>) -> Outcome<()> {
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
    /// Confirmed synthetic-only paths; never used to claim normal settlement.
    disposable_probe_paths: bool,
}

impl Totals {
    fn waiting(self) -> Option<usize> {
        self.held
            .checked_add(self.conflicts)?
            .checked_add(self.failed)?
            .checked_add(self.pending)
    }
}

/// Check the upper layer, keep an undo copy of what passes, and apply it.
/// An entry a sync moved aside and could not remove joins `leftover`, kept
/// until the session's final report, even when the sync then failed.
fn sync(
    base: &Value,
    workspace: &Path,
    keeper: &journal::Keeper,
    progress: &mut SyncProgress,
) -> Outcome<Totals> {
    if !progress.can_sync() {
        return Err(final_sync_unverified());
    }
    let checked = progress
        .read_reply(native("sync_session_overlay", base.clone())?)
        .ok_or_else(|| unavailable("sync_invalid_reply"))?;
    // A check writes nothing to the workspace. One cut short, such as by a
    // file the harness removed during the walk, is safe to retry.
    if checked.incomplete {
        return Err(unavailable("sync_incomplete"));
    }
    let settled = if checked.applied.is_empty() {
        checked
    } else {
        let writer = journal::keep_applied(keeper, workspace, &checked.applied)?;
        let mut request = base.clone();
        request["apply"] = json!(checked.applied);
        let value = native("sync_session_overlay", request).inspect_err(|_| {
            progress.mark_unverified();
        })?;
        let settled = progress
            .read_reply(value)
            .ok_or_else(|| unavailable("sync_invalid_reply"))?;
        if !progress.may_narrow_undo(&checked, &settled) {
            // A partial or unchecked receipt cannot narrow the prior
            // published undo record, even if some writes are reported.
            return Err(unavailable("sync_unverified_apply"));
        }
        journal::settle_applied(writer, &settled.applied).inspect_err(|_| {
            progress.mark_unverified();
        })?;
        settled
    };
    Ok(Totals {
        held: settled.held.len(),
        conflicts: settled.conflicts.len(),
        failed: settled.failed.len(),
        pending: settled.pending.len(),
        disposable_probe_paths: settled
            .only_probe_paths(Path::new(conformance::SYNCED), Path::new(conformance::HELD)),
    })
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
    let stop = take_stop_signals()?;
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
    // The harness gets the proxy variables only when the relay is bound.
    let passed: Vec<&str> = PASSED
        .iter()
        .copied()
        .chain(options.pass_env.iter().map(String::as_str))
        .collect();
    let environment = environment(&passed, route.map(|(egress, _)| egress), &trust)?;
    let mut write_denials = Vec::new();
    if let Some(inside) = guard_command::contained_entry::guard_home_within(&workspace, &guard_home)
    {
        write_denials.push(wire_path(&inside));
    }
    let _cleanup = crate::contained_background::AfterRun::new(&guard_home);
    let keeper = journal::Keeper::open(&guard_home, &session.id)?;
    let check = options.check.then(|| {
        let bound: Vec<&Path> = std::iter::once(workspace.as_path())
            .chain(options.state_dirs.iter().map(PathBuf::as_path))
            .chain(options.config_files.iter().map(PathBuf::as_path))
            .chain(options.exec_roots.iter().map(PathBuf::as_path))
            .collect();
        conformance::Check {
            provider: conformance::LINUX_ENVELOPE,
            hidden: conformance::hidden_paths(&home, &guard_home, &bound),
            target: conformance::Target::open(),
        }
    });
    let launch = Launch {
        sync_root: workspace.clone(),
        workspace,
        request,
        environment,
        write_denials,
        keeper,
        check,
        result: None,
    };
    drive(launch, &mut session, &stop, &events)
}

/// One envelope ready to start: what the box is asked for, and where its
/// changes are synced to.
pub(super) struct Launch {
    /// The workspace path, as the box and the harness see it.
    pub(super) workspace: PathBuf,
    /// Where checked changes land: the workspace itself, or inside the
    /// strict VM the bound lower path below the overlay.
    pub(super) sync_root: PathBuf,
    /// The `session_envelope_argv` request.
    pub(super) request: Value,
    pub(super) environment: Vec<(String, String)>,
    pub(super) write_denials: Vec<String>,
    pub(super) keeper: journal::Keeper,
    /// Run the conformance probe instead of the harness.
    pub(super) check: Option<conformance::Check>,
    /// Where the strict VM leaves the count of changes not applied, for the
    /// host that keeps the session directory.
    pub(super) result: Option<PathBuf>,
}

/// Start the box, sync while it runs and once it exits, and report what
/// was not applied; the harness's exit code.
pub(super) fn drive(
    mut launch: Launch,
    session: &mut SessionDir,
    stop: &StopSignals,
    events: &mpsc::Receiver<()>,
) -> Outcome<i32> {
    let start = |_| Failure::new(SANDBOX_UNAVAILABLE, "The session envelope could not start.");
    if let Some(check) = &launch.check {
        check.prepare(
            &launch.sync_root,
            &session.path,
            &mut launch.request,
            &mut launch.write_denials,
        )?;
    }
    let argv: Vec<String> =
        serde_json::from_value(native("session_envelope_argv", launch.request.clone())?)
            .map_err(|_| unavailable("invalid_reply"))?;
    if argv.is_empty() {
        return Err(unavailable("invalid_reply"));
    }
    // A path nothing synced that changed on the host after this moment was
    // changed by the host, so the sync never overwrites it.
    let started_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_nanos()).ok())
        .ok_or_else(|| unavailable("clock"))?;
    let upper = session.path.join("upper");
    let base = json!({
        "started_ns": started_ns,
        "workspace": path_text(&launch.sync_root)?,
        "upper": path_text(&upper)?,
        "write_denials": launch.write_denials,
        "record": path_text(&session.path.join("record.json"))?,
    });
    // The launcher restores stop signals before starting the backend.
    let launcher = std::env::current_exe().map_err(start)?;
    let mut child = Command::new(launcher)
        .arg(crate::contained_workspace_sink::LAUNCH_COMMAND)
        .arg(crate::contained_workspace_sink::process::HOST_STEP)
        .args(&argv)
        .env_clear()
        .envs(launch.environment.iter().cloned())
        .current_dir(&launch.workspace)
        .spawn()
        .map_err(start)?;
    stop.child
        .store(i32::try_from(child.id()).unwrap_or(0), Ordering::SeqCst);
    let (sync_root, keeper) = (&launch.sync_root, &launch.keeper);
    let mut progress = SyncProgress::default();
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
        // The check syncs only after the probe ends.
        if launch.check.is_none() && (reported || last.elapsed() >= QUIET) {
            while events.try_recv().is_ok() {}
            // Retry known pre-apply failures; uncertain settlement stays refused.
            let _ = sync(&base, sync_root, keeper, &mut progress);
            last = Instant::now();
        }
    };
    if let Some(check) = &launch.check {
        let before = conformance::synced(sync_root);
        let totals = sync(&base, sync_root, keeper, &mut progress).ok();
        let waiting = progress.final_waiting(totals.and_then(Totals::waiting));
        // Only a successful explicit conformance probe with exclusively its
        // own synthetic paths may dispose its intentionally held artifacts.
        let disposable = status.success()
            && totals.is_some_and(|totals| totals.disposable_probe_paths)
            && progress.leftover.is_empty()
            && waiting.is_some_and(|count| count > 0);
        let confirmed_held = if disposable {
            totals.map(|totals| totals.held)
        } else {
            None
        };
        let status = check.finish(sync_root, &upper, before, confirmed_held);
        let probe_disposable = disposable && status == 0 && progress.can_sync();
        if !probe_disposable {
            session.keep = true;
        }
        if let Some(result) = &launch.result {
            if std::fs::write(
                result,
                json!({ "waiting": waiting, "probe_disposable": probe_disposable }).to_string(),
            )
            .is_err()
            {
                session.keep = true;
                return Err(final_sync_unverified());
            }
        }
        if waiting.is_none() {
            return Err(final_sync_unverified());
        }
        return Ok(if probe_disposable { status } else { 1 });
    }
    // Only the final sync count and retained leftovers count.
    let waiting = sync(&base, sync_root, keeper, &mut progress)
        .ok()
        .and_then(Totals::waiting);
    if !progress.leftover.is_empty() {
        session.keep = true;
        eprintln!(
            "hol-guard sandbox: {} entry(s) a sync moved aside could not be removed from the \
             workspace; each sits beside the path it made way for.",
            progress.leftover.len()
        );
    }
    let waiting = progress.final_waiting(waiting);
    match waiting {
        Some(0) => {}
        Some(waiting) => {
            session.keep = true;
            eprintln!(
                "hol-guard sandbox: {waiting} change(s) from the session were not applied to \
                 the workspace; the session directory keeps them."
            );
        }
        None => {
            session.keep = true;
            eprintln!(
                "hol-guard sandbox: the final sync of the session failed; the session directory \
                 keeps every change not yet applied."
            );
        }
    }
    if let Some(result) = &launch.result {
        // The host keeps its share of the session unless this says none.
        if std::fs::write(result, json!({ "waiting": waiting }).to_string()).is_err() {
            session.keep = true;
            return Err(final_sync_unverified());
        }
    }
    if waiting.is_none() {
        return Err(final_sync_unverified());
    }
    use std::os::unix::process::ExitStatusExt;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

fn final_sync_unverified() -> Failure {
    Failure::new(SANDBOX_UNAVAILABLE, "The command ran, but Guard could not verify final workspace settlement. Unconfirmed changes and any published undo record are retained.")
}

#[cfg(test)]
#[path = "contained_workspace_sink_envelope_session_tests.rs"]
mod tests;
