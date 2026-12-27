//! A standalone daemon leaves the cause of its exit in the lifecycle journal.
//!
//! SIGTERM is recorded by the daemon itself. SIGKILL cannot be, so the next
//! daemon to start names the one that vanished.
#![cfg(unix)]

use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use serde_json::{json, Value};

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

/// A daemon that has reported ready. Its standard input stays open, as a
/// launcher leaves it, and it is killed if a test fails before stopping it.
struct Daemon {
    child: Child,
    _stdin: ChildStdin,
    port: u16,
}

impl Daemon {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn stop(mut self, signal: Signal) -> std::process::ExitStatus {
        kill(Pid::from_raw(self.pid() as i32), signal).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "the daemon did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn private_home() -> tempfile::TempDir {
    let home = tempfile::Builder::new()
        .prefix("exit-records")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
    home
}

fn start(home: &Path) -> Daemon {
    launch_daemon(home, Command::new(runtime_binary()))
}

fn launch_daemon(home: &Path, mut command: Command) -> Daemon {
    let launch = json!({
        "schema": "guard-daemon-serve-launch.v1",
        "guard_home": home,
        "port": 0,
        "store_path": home.join("guard.db"),
        "source": "daemon",
        "busy_timeout_ms": 5000,
        "cli_command": ["/usr/bin/false"],
        "state": {"compatibility_version": 2, "package_version": "9.9.9"},
    });
    let mut child = command
        .args(["daemon-serve", "--guard-home"])
        .arg(home)
        .args(["--port", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(format!("{launch}\n").as_bytes()).unwrap();
    stdin.flush().unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let mut daemon = Daemon {
        child,
        _stdin: stdin,
        port: 0,
    };
    let reported: Value = serde_json::from_str(ready.trim()).unwrap_or_else(|_| {
        panic!("the daemon did not report ready: {ready:?}");
    });
    assert_eq!(reported["pid"], daemon.pid());
    daemon.port = u16::try_from(reported["port"].as_u64().unwrap()).unwrap();
    daemon
}

#[test]
fn inherited_ignored_termination_keeps_intake_open() {
    let home = private_home();
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", "trap '' TERM; exec \"$@\"", "launcher"])
        .arg(runtime_binary());
    let daemon = launch_daemon(home.path(), command);
    kill(Pid::from_raw(daemon.pid() as i32), Signal::SIGTERM).unwrap();
    for _ in 0..5 {
        std::thread::sleep(Duration::from_millis(50));
        let mut socket = std::net::TcpStream::connect(("127.0.0.1", daemon.port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut line = String::new();
        BufReader::new(socket).read_line(&mut line).unwrap();
        assert!(line.contains(" 200 "), "{line}");
    }
    assert!(events_of(home.path(), daemon.pid(), "exiting").is_empty());
}

fn journal(home: &Path) -> Vec<Value> {
    let mut names: Vec<_> = fs::read_dir(home.join("daemon-lifecycle"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|path| fs::read(path).ok())
        .filter_map(|bytes| serde_json::from_slice(&bytes).ok())
        .collect()
}

fn events_of(home: &Path, pid: u32, event: &str) -> Vec<Value> {
    journal(home)
        .into_iter()
        .filter(|record| record["pid"] == pid && record["event"] == event)
        .collect()
}

#[test]
fn a_terminated_daemon_records_why_and_a_killed_one_is_named_by_the_next() {
    let home = private_home();

    let first = start(home.path());
    let first_pid = first.pid();
    let status = first.stop(Signal::SIGTERM);
    assert_eq!(status.signal(), Some(Signal::SIGTERM as i32), "{status:?}");
    let exits = events_of(home.path(), first_pid, "exiting");
    assert_eq!(exits.len(), 1, "{:?}", journal(home.path()));
    assert_eq!(exits[0]["reason"], "signal_term");

    let second = start(home.path());
    let second_pid = second.pid();
    second.stop(Signal::SIGKILL);
    assert!(events_of(home.path(), second_pid, "exiting").is_empty());

    let third = start(home.path());
    let unclean = events_of(home.path(), second_pid, "unclean_exit_detected");
    assert_eq!(unclean.len(), 1, "{:?}", journal(home.path()));
    assert_eq!(unclean[0]["reason"], "no_exit_record");
    assert_eq!(unclean[0]["by_pid"], third.pid());
    // The first daemon said why it stopped, so it is not named again.
    assert!(events_of(home.path(), first_pid, "unclean_exit_detected").is_empty());
    third.stop(Signal::SIGTERM);

    let log = fs::read_to_string(home.path().join("logs").join("daemon.log")).unwrap();
    assert!(
        log.contains(&format!("exiting pid={first_pid} reason=signal_term")),
        "{log}"
    );
}

fn start_with_interrupt_disposition(home: &Path, ignored: bool) -> Daemon {
    use nix::libc;

    let mut command = Command::new(runtime_binary());
    // SAFETY: prepare initialized signal storage before the child exists;
    // sigemptyset/sigaddset only modify these local values.
    let (action, signals) = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        let mut signals: libc::sigset_t = std::mem::zeroed();
        action.sa_sigaction = if ignored {
            libc::SIG_IGN
        } else {
            libc::SIG_DFL
        };
        assert_eq!(libc::sigemptyset(&mut action.sa_mask), 0);
        assert_eq!(libc::sigemptyset(&mut signals), 0);
        assert_eq!(libc::sigaddset(&mut signals, libc::SIGINT), 0);
        (action, signals)
    };
    // SAFETY: only the synthetic child, before exec, calls async-signal-safe
    // sigaction/sigprocmask with prepared storage. The test runner's signal
    // disposition and mask are untouched.
    unsafe {
        command.pre_exec(move || {
            if libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut()) != 0
                || libc::sigprocmask(libc::SIG_UNBLOCK, &signals, std::ptr::null_mut()) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    launch_daemon(home, command)
}

fn assert_health(daemon: &Daemon) {
    let mut socket = std::net::TcpStream::connect(("127.0.0.1", daemon.port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap();
    let mut line = String::new();
    BufReader::new(socket).read_line(&mut line).unwrap();
    assert!(line.contains(" 200 "), "{line}");
}

#[test]
fn default_process_interrupt_exits_cleanly_and_records_its_reason() {
    let home = private_home();
    let daemon = start_with_interrupt_disposition(home.path(), false);
    assert_health(&daemon);
    let pid = daemon.pid();
    let status = daemon.stop(Signal::SIGINT);
    assert_eq!(status.code(), Some(0), "{status:?}");
    let exits = events_of(home.path(), pid, "exiting");
    assert_eq!(exits.len(), 1, "{:?}", journal(home.path()));
    assert_eq!(exits[0]["reason"], "signal_int");

    // A successor sees a recorded clean exit, not a vanished predecessor.
    let restarted = start(home.path());
    assert_health(&restarted);
    assert!(events_of(home.path(), pid, "unclean_exit_detected").is_empty());
    let status = restarted.stop(Signal::SIGTERM);
    assert_eq!(status.signal(), Some(Signal::SIGTERM as i32), "{status:?}");
}

#[test]
fn inherited_ignored_process_interrupt_preserves_intake() {
    let home = private_home();
    let daemon = start_with_interrupt_disposition(home.path(), true);
    assert_health(&daemon);
    let pid = daemon.pid();
    kill(Pid::from_raw(pid as i32), Signal::SIGINT).unwrap();
    for _ in 0..5 {
        std::thread::sleep(Duration::from_millis(50));
        assert_health(&daemon);
    }
    assert!(events_of(home.path(), pid, "exiting").is_empty());
    let status = daemon.stop(Signal::SIGTERM);
    assert_eq!(status.signal(), Some(Signal::SIGTERM as i32), "{status:?}");
    let exits = events_of(home.path(), pid, "exiting");
    assert_eq!(exits.len(), 1, "{:?}", journal(home.path()));
    assert_eq!(exits[0]["reason"], "signal_term");
}

#[test]
fn a_launch_that_names_another_daemon_records_its_failure() {
    let home = private_home();
    let status = Command::new(runtime_binary())
        .args(["daemon-serve", "--guard-home"])
        .arg(home.path())
        .args(["--port", "1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
    let failures: Vec<Value> = journal(home.path())
        .into_iter()
        .filter(|record| record["event"] == "start_failed")
        .collect();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0]["reason"], "launch_config_invalid");
}
