//! Ctrl-C while `browser-driver draft` waits for a tool list stops the server it started.
#![cfg(unix)]

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;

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

fn wait_for<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(value) = ready() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        sleep(Duration::from_millis(50));
    }
}

#[test]
fn an_interrupt_while_listing_stops_the_server_and_writes_nothing() {
    let folder = tempfile::tempdir().unwrap();
    let server = folder.path().join("silent-server");
    let noted = folder.path().join("server.pid");
    // The server never answers, and keeps running when its input closes.
    fs::write(
        &server,
        format!(
            "#!/bin/sh\necho $$ > '{0}.part'\nmv '{0}.part' '{0}'\nexec sleep 60\n",
            noted.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&server, fs::Permissions::from_mode(0o755)).unwrap();
    let output = folder.path().join("drafted.json");
    // A relative command also proves the server starts from the caller's folder.
    let mut draft = Command::new(runtime_binary())
        .args(["browser-driver", "draft", "--command", "./silent-server"])
        .args(["--slug", "silent", "--server", "silent", "--output"])
        .arg(&output)
        .current_dir(folder.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let server_pid = wait_for("the server to start", || {
        assert!(draft.try_wait().unwrap().is_none(), "the draft ended early");
        fs::read_to_string(&noted).ok()?.trim().parse().ok()
    });
    kill(Pid::from_raw(draft.id() as i32), Signal::SIGINT).unwrap();
    let status = wait_for("the draft to stop", || draft.try_wait().unwrap());
    assert!(!status.success());
    // An exit code, not a death by signal: the draft stayed alive to clean up.
    assert!(status.code().is_some());
    wait_for("the server to stop", || {
        kill(Pid::from_raw(server_pid), None).is_err().then_some(())
    });
    assert!(!output.exists());
}
