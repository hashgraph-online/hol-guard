//! The worker host child (`desktop daemon-workers`): starting it, waiting on
//! it, and ending both children that publish policy when neither can.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::ReadConfig;
use crate::onefile_open_paths::{isolate_group, kill_group};

/// The CLI arguments for the worker host.
pub(in crate::daemon_edge) fn host_args(guard_home: &str) -> [String; 4] {
    [
        "desktop".to_owned(),
        "daemon-workers".to_owned(),
        "--guard-home".to_owned(),
        guard_home.to_owned(),
    ]
}

/// Runs the worker host until it exits and returns `None` when it could not
/// be started. Its standard input stays open while this process lives.
/// `ready` hears once the host has made its first policy publication.
pub(in crate::daemon_edge) fn run_host(
    config: &ReadConfig,
    ready: Option<mpsc::Sender<()>>,
) -> Option<()> {
    let (argv, guard_home, cwd) = config.cli()?;
    let (program, prefix) = argv.split_first()?;
    let mut command = Command::new(program);
    command
        .args(prefix)
        .args(host_args(guard_home))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    isolate_group(&mut command);
    let started = Instant::now();
    let mut child = command.spawn().ok()?;
    // Held, never written: the host stops when this end closes.
    let _input = child.stdin.take();
    if let Some(output) = child.stdout.take() {
        let journal = std::path::PathBuf::from(guard_home);
        let _ = thread::Builder::new()
            .name("daemon-worker-host-output".into())
            .spawn(move || {
                let mut lines = BufReader::new(output);
                read_host_start(&mut lines, &journal, ready);
                // Anything later is drained so the host never blocks on it.
                let _ = std::io::copy(&mut lines, &mut std::io::sink());
            });
    }
    wait_for_host(&mut child, started);
    Some(())
}

/// How often a running host is checked for its exit and a requested restart.
const HOST_POLL: Duration = Duration::from_millis(250);

/// When the running worker host was last asked to restart.
fn host_restart() -> &'static Mutex<Option<Instant>> {
    static REQUESTED: Mutex<Option<Instant>> = Mutex::new(None);
    &REQUESTED
}

/// Returns once the host has exited. A host started before the last restart
/// request is ended here, by the thread that owns it.
fn wait_for_host(child: &mut Child, started: Instant) {
    loop {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        if restart_requested_since(started) {
            kill_group(child);
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
        thread::sleep(HOST_POLL);
    }
}

/// Whether a restart was requested after `started`.
pub(in crate::daemon_edge) fn restart_requested_since(started: Instant) -> bool {
    host_restart()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some_and(|requested| requested >= started)
}

/// Waits between two host starts, in short steps: `true` as soon as a restart
/// is asked for after `started`, because every hook waits on the next host.
pub(in crate::daemon_edge) fn wait_or_restart(
    wait: Duration,
    started: Instant,
    sleep: &mut impl FnMut(Duration),
) -> bool {
    let mut left = wait;
    while !left.is_zero() {
        if restart_requested_since(started) {
            return true;
        }
        let step = left.min(HOST_POLL);
        sleep(step);
        left -= step;
    }
    restart_requested_since(started)
}

/// Ends both children that publish policy. The worker host's supervisor and
/// the next library call start their replacements. As when the daemon itself
/// restarts, a helper launcher ends with its publisher because its input
/// closes, and a commit left behind is held off by the publication lock and
/// refused by its generation.
pub(in crate::daemon_edge) fn restart_publishers(guard_home: &Path, reason: &str) {
    crate::daemon_edge::lifecycle::record(
        guard_home,
        "publishers_restarted",
        Some(reason),
        None,
        None,
    );
    *host_restart()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
    if let Some(guard_home) = guard_home.to_str() {
        super::retire_current(guard_home);
    }
}

/// The most start steps one host may journal before it says `ready`.
pub(super) const MAX_HOST_PHASES: usize = 16;

/// Reads the host's start lines up to `ready`. Each `phase <step>` line is
/// journaled as `host_<step>`, so a slow start names the step that spent it;
/// `ready` is heard once, and any other line ends the start without it.
pub(in crate::daemon_edge) fn read_host_start(
    lines: &mut impl BufRead,
    guard_home: &std::path::Path,
    ready: Option<mpsc::Sender<()>>,
) {
    let mut line = String::new();
    for _ in 0..=MAX_HOST_PHASES {
        line.clear();
        if !matches!(lines.read_line(&mut line), Ok(read) if read > 0) {
            return;
        }
        let text = line.trim_end();
        if text == "ready" {
            if let Some(ready) = ready {
                let _ = ready.send(());
            }
            return;
        }
        let Some(step) = text.strip_prefix("phase ") else {
            return;
        };
        crate::daemon_edge::lifecycle::record(
            guard_home,
            &format!("host_{step}"),
            None,
            None,
            None,
        );
    }
}
