//! macOS lifecycle regression tests for `__guard-denial-log-relay`.
//!
//! Verifies that owned `/usr/bin/log stream` readers exit and are reaped on:
//! - normal owner shutdown (closing the liveness pipe) and repeated cycles,
//! - abrupt owner death (`SIGKILL`), without leaving PPID 1 orphans, and
//! - overlapping concurrent monitors where killing one owner leaves the
//!   surviving monitor alive and reading from its own stream.

#![cfg(target_os = "macos")]

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const STEP_TIMEOUT: Duration = Duration::from_secs(5);

fn runtime_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hol-guard-runtime")
}

/// Returns `(pid, ppid)` for every running `/usr/bin/log stream` matching the
/// Guard sandbox denial predicate.
fn matching_log_streams() -> Vec<(u32, u32)> {
    let out = Command::new("/bin/ps")
        .args(["-ax", "-o", "pid=,ppid=,command="])
        .output()
        .expect("ps");
    let text = String::from_utf8_lossy(&out.stdout);
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.contains("/usr/bin/log stream") && line.contains("guard-run:") {
            let mut parts = line.split_whitespace();
            if let (Some(pid), Some(ppid)) = (parts.next(), parts.next()) {
                if let (Ok(pid), Ok(ppid)) = (pid.parse::<u32>(), ppid.parse::<u32>()) {
                    rows.push((pid, ppid));
                }
            }
        }
    }
    rows
}

fn wait_for_child_log_stream(relay_pid: u32, timeout: Duration) -> Option<u32> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some((pid, _)) = matching_log_streams()
            .into_iter()
            .find(|&(_, ppid)| ppid == relay_pid)
        {
            return Some(pid);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

fn wait_until_pid_gone(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !matching_log_streams().iter().any(|&(p, _)| p == pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn read_line_bounded(
    mut reader: BufReader<std::process::ChildStdout>,
    timeout: Duration,
) -> (String, BufReader<std::process::ChildStdout>) {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let res = reader.read_line(&mut line).map(|_| (line, reader));
        let _ = tx.send(res);
    });
    rx.recv_timeout(timeout)
        .expect("timed out waiting for stdout line")
        .expect("read stdout line")
}

fn wait_child_bounded(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return status;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("child {} did not exit within {:?}", child.id(), timeout);
}

fn spawn_relay() -> (Child, BufReader<std::process::ChildStdout>) {
    let mut child = Command::new(runtime_bin())
        .arg("__guard-denial-log-relay")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn relay");
    let stdout = BufReader::new(child.stdout.take().expect("stdout"));
    (child, stdout)
}

#[test]
fn normal_exit_and_repeated_cycles_leave_no_leaked_log_streams() {
    for _ in 0..3 {
        let (mut relay, reader) = spawn_relay();
        let (header, _reader) = read_line_bounded(reader, STEP_TIMEOUT);
        assert!(
            !header.is_empty(),
            "expected /usr/bin/log stream header line"
        );
        let log_pid = wait_for_child_log_stream(relay.id(), STEP_TIMEOUT)
            .expect("expected child /usr/bin/log stream under relay");

        // Normal owner shutdown: close the liveness pipe.
        drop(relay.stdin.take());
        let status = wait_child_bounded(&mut relay, STEP_TIMEOUT);
        assert!(status.success(), "relay exited with {status}");
        assert!(
            wait_until_pid_gone(log_pid, STEP_TIMEOUT),
            "owned /usr/bin/log stream {log_pid} leaked after normal shutdown"
        );
    }
}

#[test]
fn abrupt_owner_sigkill_reaps_owned_log_stream_while_concurrent_monitor_survives() {
    // Monitor B: surviving concurrent monitor owned directly by this test.
    let (mut survivor_relay, survivor_reader) = spawn_relay();
    let (_survivor_header, _survivor_reader) = read_line_bounded(survivor_reader, STEP_TIMEOUT);
    let survivor_log_pid = wait_for_child_log_stream(survivor_relay.id(), STEP_TIMEOUT)
        .expect("survivor /usr/bin/log stream");

    // Monitor A: separate owner process that holds the liveness pipe open to its
    // own relay, then dies abruptly from SIGKILL.
    let script = format!(
        "import subprocess, sys, time; \
         p = subprocess.Popen([{bin:?}, '__guard-denial-log-relay'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL); \
         line = p.stdout.readline(); \
         print(p.pid, flush=True); \
         time.sleep(60)",
        bin = runtime_bin()
    );
    let mut owner_a = Command::new("/usr/bin/python3")
        .args(["-c", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn owner A");
    let owner_a_out = BufReader::new(owner_a.stdout.take().expect("owner A stdout"));
    let (relay_a_pid_line, _owner_a_out) = read_line_bounded(owner_a_out, STEP_TIMEOUT);
    let relay_a_pid: u32 = relay_a_pid_line.trim().parse().expect("parse relay A pid");
    let log_a_pid =
        wait_for_child_log_stream(relay_a_pid, STEP_TIMEOUT).expect("owner A /usr/bin/log stream");

    // Abruptly SIGKILL Owner A (simulates crash / OOM / forced termination).
    owner_a.kill().expect("SIGKILL owner A");
    let _ = wait_child_bounded(&mut owner_a, STEP_TIMEOUT);

    // Owner A's /usr/bin/log stream MUST exit promptly without leaking to PPID 1.
    assert!(
        wait_until_pid_gone(log_a_pid, STEP_TIMEOUT),
        "owner A /usr/bin/log stream {log_a_pid} leaked after owner SIGKILL"
    );

    // Surviving Monitor B's /usr/bin/log stream MUST still be alive and attached.
    let still_alive = matching_log_streams()
        .into_iter()
        .any(|(pid, ppid)| pid == survivor_log_pid && ppid == survivor_relay.id());
    assert!(
        still_alive,
        "surviving concurrent monitor {survivor_log_pid} was disrupted when owner A died"
    );

    // Cleanly shut down Monitor B and confirm return to baseline.
    drop(survivor_relay.stdin.take());
    let status = wait_child_bounded(&mut survivor_relay, STEP_TIMEOUT);
    assert!(status.success(), "survivor relay exited with {status}");
    assert!(
        wait_until_pid_gone(survivor_log_pid, STEP_TIMEOUT),
        "survivor /usr/bin/log stream {survivor_log_pid} leaked after shutdown"
    );
}
