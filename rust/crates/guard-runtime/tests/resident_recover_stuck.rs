//! `resident-recover` stops a real managed resident whose evaluation worker is
//! stuck, or that is frozen, and the next resident serves normally.
//!
//! Debug builds let a test hold an evaluation worker
//! (`HOL_GUARD_TEST_HOLD_EVALUATION_FILE`) and shorten the stuck limit
//! (`HOL_GUARD_TEST_STUCK_AFTER_MS`). Release builds compile both out, so this
//! file only runs in debug builds.
#![cfg(all(unix, debug_assertions))]

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

/// See `optional_command_authoring.rs`: nextest archives move the binary.
fn runtime_binary() -> OsString {
    [
        "NEXTEST_BIN_EXE_hol-guard-runtime",
        "NEXTEST_BIN_EXE_hol_guard_runtime",
    ]
    .into_iter()
    .find_map(std::env::var_os)
    .unwrap_or_else(|| env!("CARGO_BIN_EXE_hol-guard-runtime").into())
}

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("recover-stuck")
            .tempdir_in("/tmp")
            .unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let state = dir.path().join(".hol-guard").join("native-runtime");
        fs::create_dir_all(&state).unwrap();
        for folder in [dir.path().join(".hol-guard"), state] {
            fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let home = Self { dir };
        home.provision_verifier_key();
        home
    }

    /// The resident refuses to serve until the policy verifier key exists.
    fn provision_verifier_key(&self) {
        let mut child = self
            .command()
            .args(["provision-verifier-key", "--stdin"])
            .arg(self.state())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let master = "5a".repeat(32);
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!(r#"{{"policy_integrity_key":"{master}"}}"#).as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "key provision failed: {output:?}");
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join(".hol-guard").join("native-runtime")
    }

    /// While this file exists, the resident's evaluation workers hold every
    /// request they take.
    fn hold_marker(&self) -> PathBuf {
        self.dir.path().join("hold-evaluation")
    }

    fn command(&self) -> Command {
        let mut command = Command::new(runtime_binary());
        command
            .env("HOME", self.dir.path())
            .env("HOL_GUARD_TEST_STUCK_AFTER_MS", "300")
            .env("HOL_GUARD_TEST_HOLD_EVALUATION_FILE", self.hold_marker());
        command
    }

    /// Start a resident. The prewarm holds a client lease for two minutes so
    /// an ownerless resident does not retire under the test; it runs in the
    /// background and is reaped once the test is done with that resident.
    fn start(&self) -> Reaped {
        let prewarm = Reaped(Some(
            self.command()
                .args(["resident-prewarm", "--state-dir"])
                .arg(self.state())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        self.wait_for("serving", Duration::from_secs(30));
        prewarm
    }

    fn recover(&self, dry_run: bool) -> Value {
        let mut command = self.command();
        command
            .args(["resident-recover", "--state-dir"])
            .arg(self.state());
        if dry_run {
            command.arg("--dry-run");
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "recover failed: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// Send the resident's evaluation-lane `health` operation, the one the
    /// prewarm uses, without waiting for its answer.
    fn send_evaluation(&self) -> Reaped {
        let mut child = self
            .command()
            .args(["resident-client", "--stdin"])
            .arg(self.state())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let reaped = Reaped(Some(child));
        stdin
            .unwrap()
            .write_all(br#"{"operation":"health","request":{}}"#)
            .unwrap();
        reaped
    }

    fn wait_for(&self, state: &str, within: Duration) -> Value {
        let deadline = Instant::now() + within;
        loop {
            let recovery = self.recover(true);
            if recovery["state"] == state {
                return recovery;
            }
            assert!(
                Instant::now() < deadline,
                "resident never reached {state}: {recovery}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = Command::new(runtime_binary())
            .env("HOME", self.dir.path())
            .args(["resident-stop", "--state-dir"])
            .arg(self.state())
            .output();
    }
}

/// A child process killed and reaped when dropped, so a failed assertion
/// leaves no client or prewarm running behind the test.
struct Reaped(Option<Child>);

impl Reaped {
    /// Wait for the client and return the reply it printed.
    fn answer(mut self) -> Value {
        let output = self.0.take().unwrap().wait_with_output().unwrap();
        assert!(output.status.success(), "the client failed: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

impl Drop for Reaped {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn published_pids(state: &Path) -> Vec<u64> {
    let mut pids = Vec::new();
    for entry in walk(state) {
        let Ok(text) = fs::read_to_string(&entry) else {
            continue;
        };
        if let Ok(Value::Object(record)) = serde_json::from_str::<Value>(&text) {
            if let Some(pid) = record.get("process_id").and_then(Value::as_u64) {
                pids.push(pid);
            }
        }
    }
    pids
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(walk(&path));
        } else if path.extension().is_some_and(|ext| ext == "json") {
            found.push(path);
        }
    }
    found
}

fn alive(pid: u64) -> bool {
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None).is_ok()
}

#[test]
fn recover_stops_a_resident_whose_evaluation_worker_is_stuck() {
    let home = Home::new();
    let prewarm = home.start();
    let before = published_pids(&home.state());
    assert!(!before.is_empty(), "no resident record was published");

    fs::write(home.hold_marker(), b"").unwrap();
    let held = home.send_evaluation();
    let stuck = home.wait_for("stuck", Duration::from_secs(15));
    assert!(stuck["stuck_workers"].as_u64().unwrap() >= 1, "{stuck}");
    assert_eq!(stuck["stopped"], false, "a dry run must not stop it");

    // The hold would keep the replacement from answering too, so release it as
    // soon as the stuck resident is gone. An ownerless resident retires on its
    // own about a second after its last lease goes; the prewarm holds one
    // throughout, as a live session would, so only the stop can end this one.
    let (marker, stopped) = (home.hold_marker(), before.clone());
    let release = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        while stopped.iter().any(|pid| alive(*pid)) {
            assert!(Instant::now() < deadline, "the stuck resident kept running");
            std::thread::sleep(Duration::from_millis(50));
        }
        fs::remove_file(marker).unwrap();
    });
    let recovery = home.recover(false);
    release.join().unwrap();
    drop(held);
    assert_eq!(recovery["state"], "stuck", "{recovery}");
    assert_eq!(recovery["stopped"], true, "{recovery}");
    assert!(recovery.get("stop_error").is_none(), "{recovery}");
    assert!(recovery.get("start_error").is_none(), "{recovery}");

    let deadline = Instant::now() + Duration::from_secs(10);
    while home.recover(true)["state"] == "stuck" {
        assert!(Instant::now() < deadline, "a stuck resident is still there");
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(prewarm);

    let prewarm = home.start();
    let reply = home.send_evaluation().answer();
    assert_eq!(
        reply["status"], "ready",
        "the fresh resident did not serve: {reply}"
    );
    let fresh = home.recover(true);
    assert_eq!(fresh["state"], "serving", "{fresh}");
    assert_eq!(fresh["stuck_workers"], 0, "{fresh}");
    let after = published_pids(&home.state());
    assert!(
        after.iter().any(|pid| !before.contains(pid)),
        "no fresh resident replaced the stopped one: {before:?} -> {after:?}"
    );
    drop(prewarm);
}

fn signal(pid: u64, signal: nix::sys::signal::Signal) {
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), signal).unwrap();
}

/// Continues a process when dropped, so a failed assertion leaves no frozen
/// process behind the test. One that is gone already needs nothing.
struct Frozen(u64);

impl Frozen {
    fn new(pid: u64) -> Self {
        signal(pid, nix::sys::signal::Signal::SIGSTOP);
        Self(pid)
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(self.0 as i32),
            nix::sys::signal::Signal::SIGCONT,
        );
    }
}

fn parent_of(pid: u64) -> u64 {
    let output = Command::new("ps")
        .args(["-o", "ppid=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// A frozen resident holds the owner lock, so before this was handled nothing
/// could replace it and `resident-recover` only reported `unanswered`.
fn a_frozen_resident_is_replaced(freeze_supervisor: bool) {
    let home = Home::new();
    let prewarm = home.start();
    let before = published_pids(&home.state());
    assert_eq!(before.len(), 1, "expected one resident: {before:?}");
    let resident = before[0];
    let supervisor = parent_of(resident);
    assert!(supervisor > 1, "the resident has no supervisor");

    let _supervisor = freeze_supervisor.then(|| Frozen::new(supervisor));
    let _resident = Frozen::new(resident);
    let report = home.recover(true);
    assert_eq!(report["state"], "unresponsive", "{report}");
    assert_eq!(report["stopped"], false, "{report}");
    assert!(alive(resident), "a dry run must not end it");

    let recovery = home.recover(false);
    assert_eq!(recovery["state"], "unresponsive", "{recovery}");
    assert_eq!(recovery["stopped"], true, "{recovery}");
    assert!(recovery.get("stop_error").is_none(), "{recovery}");
    assert!(recovery.get("start_error").is_none(), "{recovery}");
    let replacement = published_pids(&home.state());
    assert!(!replacement.contains(&resident), "{replacement:?}");
    // The prewarm started the supervisor and does not collect its exit.
    drop(prewarm);
    let deadline = Instant::now() + Duration::from_secs(10);
    while alive(resident) || alive(supervisor) {
        assert!(Instant::now() < deadline, "a frozen process was left");
        std::thread::sleep(Duration::from_millis(50));
    }

    let prewarm = home.start();
    let reply = home.send_evaluation().answer();
    assert_eq!(reply["status"], "ready", "no replacement served: {reply}");
    assert!(!published_pids(&home.state()).contains(&resident));
    drop(prewarm);
}

#[test]
fn recover_replaces_a_frozen_resident() {
    a_frozen_resident_is_replaced(false);
}

#[test]
fn recover_replaces_a_resident_frozen_with_its_supervisor() {
    a_frozen_resident_is_replaced(true);
}

/// A pause shorter than the patience is not a dead resident.
#[test]
fn recover_keeps_a_resident_that_answers_again() {
    let home = Home::new();
    let prewarm = home.start();
    let resident = published_pids(&home.state())[0];
    let frozen = Frozen::new(resident);
    let thaw = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        drop(frozen);
    });
    let recovery = home.recover(false);
    thaw.join().unwrap();
    assert_eq!(recovery["stopped"], false, "{recovery}");
    assert!(alive(resident), "a resident that answers again was ended");
    assert_eq!(home.recover(false)["state"], "serving");
    drop(prewarm);
}

/// Start a daemon with its background jobs on this home and wait until it
/// reports ready. Its standard input stays open, as a launcher leaves it.
fn start_daemon(home: &Home) -> (Reaped, std::process::ChildStdin) {
    let guard_home = home.dir.path().join(".hol-guard");
    let launch = serde_json::json!({
        "schema": "guard-daemon-serve-launch.v1",
        "guard_home": guard_home,
        "user_home": home.dir.path(),
        "port": 0,
        "store_path": guard_home.join("guard.db"),
        "source": "daemon",
        "busy_timeout_ms": 5000,
        "cli_command": ["/usr/bin/false"],
        "workers": true,
        "state": {"compatibility_version": 2, "package_version": "9.9.9"},
    });
    let mut child = home
        .command()
        .args(["daemon-serve", "--guard-home"])
        .arg(&guard_home)
        .args(["--port", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let daemon = Reaped(Some(child));
    stdin.write_all(format!("{launch}\n").as_bytes()).unwrap();
    stdin.flush().unwrap();
    let mut ready = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(stdout), &mut ready).unwrap();
    assert!(ready.contains("\"pid\""), "daemon not ready: {ready:?}");
    (daemon, stdin)
}

/// Nobody runs a repair here: the running daemon notices the frozen resident,
/// ends it, starts another and says so in its log.
#[test]
fn a_running_daemon_replaces_a_frozen_resident_by_itself() {
    let home = Home::new();
    let (daemon, stdin) = start_daemon(&home);
    home.wait_for("serving", Duration::from_secs(30));
    let resident = published_pids(&home.state())[0];
    let _resident = Frozen::new(resident);

    let deadline = Instant::now() + Duration::from_secs(90);
    while alive(resident) {
        assert!(Instant::now() < deadline, "the frozen resident was left");
        std::thread::sleep(Duration::from_millis(250));
    }
    // The daemon writes this once it has seen the replacement answer.
    let path = home.dir.path().join(".hol-guard/logs/daemon.log");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let log = fs::read_to_string(&path).unwrap_or_default();
        if log.contains("resident_replaced") {
            break;
        }
        assert!(Instant::now() < deadline, "not journaled: {log}");
        std::thread::sleep(Duration::from_millis(250));
    }
    home.wait_for("serving", Duration::from_secs(30));
    assert!(!published_pids(&home.state()).contains(&resident));
    drop((daemon, stdin));
}
