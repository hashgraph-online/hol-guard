use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Output, Stdio};

use super::*;

const SNAPSHOT: &str = "policy-snapshot-v3.json";

/// The registered command for a stand-in Guard that runs `body`, started the
/// way Codex starts a hook: through a login-capable shell, input on stdin.
fn run(body: Option<&str>, mode: u32, watch: Option<&str>) -> Output {
    let home = tempfile::tempdir().unwrap();
    let guard = home.path().join("guard runtime");
    if let Some(body) = body {
        fs::write(&guard, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&guard, fs::Permissions::from_mode(mode)).unwrap();
    }
    let watch_file = home.path().join(WATCH_FILE);
    fs::write(home.path().join(SNAPSHOT), "{}").unwrap();
    if let Some(watch) = watch {
        fs::write(&watch_file, watch).unwrap();
    }
    let argv = [guard.to_string_lossy().into_owned()];
    let command =
        crate::mcp_proxy_shlex::join(&wrap(&argv, &watch_file, &home.path().join("config.toml")));
    let mut child = Command::new(SHELL)
        .args(["-c", &command])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Larger than a pipe buffer, so an unread input would break the write.
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&vec![b'x'; 1 << 20])
        .expect("the guard must consume the hook input");
    child.wait_with_output().unwrap()
}

fn stopped(output: &Output) -> bool {
    output.status.code() == Some(2)
        && String::from_utf8_lossy(&output.stderr).contains("hol-guard install codex")
}

#[test]
fn a_normal_answer_passes_through_untouched() {
    let output = run(
        Some("cat >/dev/null; printf '{\"a\":1}'; echo note >&2"),
        0o700,
        None,
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"{\"a\":1}\n");
    assert_eq!(output.stderr, b"note\n");
}

#[test]
fn a_denial_keeps_its_text_and_links() {
    let deny = r#"{"reason":"review at <link>: \\"Allow once\\" 100% \u{e9}\\n"}"#;
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join("answer");
    fs::write(&file, deny).unwrap();
    let output = run(
        Some(&format!("cat >/dev/null; cat '{}'", file.display())),
        0o700,
        None,
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim_end(), deny);
    assert!(output.stderr.is_empty());
}

#[test]
fn a_process_left_holding_stderr_does_not_hold_the_answer() {
    let home = tempfile::tempdir().unwrap();
    let log = home.path().join("log");
    let argv = ["/bin/sh", "-c", "sleep 20 >/dev/null & printf '{}'"].map(str::to_owned);
    let wrapped = wrap(&argv, &home.path().join("w"), &home.path().join("c"));
    let started = std::time::Instant::now();
    let status = Command::new(&wrapped[0])
        .args(&wrapped[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(log).unwrap())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

#[test]
fn every_other_ending_stops_the_call() {
    for (body, mode) in [
        (Some("cat >/dev/null; kill -KILL $$"), 0o700),
        (Some("printf '{'; kill -KILL $$"), 0o700),
        (Some("printf '{}'; kill -KILL $$"), 0o700),
        (Some("printf '{\"a\":'"), 0o700),
        (Some("exit 0"), 0o700),
        (Some("printf 'not an answer'"), 0o700),
        (Some("printf '{}'"), 0o600),
        (Some("cat >/dev/null; printf '{}'; exit 1"), 0o700),
        (Some("echo why >&2; exit 2"), 0o700),
        (Some("exit 2"), 0o700),
        (None, 0o700),
    ] {
        let output = run(body, mode, None);
        assert!(stopped(&output), "{body:?} {mode:o}: {output:?}");
        assert!(output.stdout.is_empty(), "{body:?}: {output:?}");
    }
}

#[test]
fn only_a_current_watch_file_lets_a_broken_guard_pass() {
    for (watch, passes) in [
        (Some("watch 0\n"), true),
        (Some("watch 99999999999\n"), true),
        (Some("watch 1\n"), false),
        (Some("watch soon\n"), false),
        (Some("protected 0\n"), false),
        (Some(""), false),
        (None, false),
    ] {
        let output = run(None, 0o700, watch);
        let code = if passes { 0 } else { 2 };
        assert_eq!(output.status.code(), Some(code), "{watch:?}: {output:?}");
    }
}

/// The guard around a missing Guard, with `home` as the state directory.
fn stop_in(home: &Path) -> Command {
    let argv = [home.join("missing").to_string_lossy().into_owned()];
    let wrapped = wrap(&argv, &home.join(WATCH_FILE), &home.join("config.toml"));
    let mut command = Command::new(&wrapped[0]);
    command
        .args(&wrapped[1..])
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    command
}

#[test]
fn a_watch_file_older_than_the_policy_or_without_one_is_ignored() {
    let home = tempfile::tempdir().unwrap();
    let (watch, snapshot) = (home.path().join(WATCH_FILE), home.path().join(SNAPSHOT));
    fs::write(&watch, "watch 0\n").unwrap();
    assert_eq!(stop_in(home.path()).status().unwrap().code(), Some(2));
    fs::write(&snapshot, "{}").unwrap();
    let at = |seconds| std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
    let file = fs::File::options().write(true).open(&snapshot).unwrap();
    file.set_modified(at(1_700_000_000)).unwrap();
    assert_eq!(stop_in(home.path()).status().unwrap().code(), Some(0));
    let watched = fs::File::options().write(true).open(&watch).unwrap();
    watched.set_modified(at(1_600_000_000)).unwrap();
    assert_eq!(stop_in(home.path()).status().unwrap().code(), Some(2));
}

#[test]
fn a_publish_in_progress_does_not_stop_a_watched_call() {
    let home = tempfile::tempdir().unwrap();
    fs::write(home.path().join(SNAPSHOT), "{}").unwrap();
    let mut child = stop_in(home.path()).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    fs::write(home.path().join(WATCH_FILE), "watch 0\n").unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

#[test]
fn only_the_exact_guard_is_unwrapped() {
    let argv = ["/g/hol-guard-runtime", BRIDGE_COMMAND, "{}"].map(str::to_owned);
    let mut wrapped = wrap(&argv, Path::new("/g/w"), Path::new("/c/config.toml"));
    let command = crate::mcp_proxy_shlex::join(&wrapped);
    assert_eq!(unwrap(shlex_split(&command).unwrap()), argv);
    assert!(!is_unguarded(&command));
    assert!(is_unguarded(&crate::mcp_proxy_shlex::join(&argv)));
    wrapped[2].push_str("; exit 0");
    assert_eq!(unwrap(wrapped.clone()), wrapped);
}

#[test]
fn the_watch_file_follows_the_posture() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path();
    fs::set_permissions(base, fs::Permissions::from_mode(0o700)).unwrap();
    publish_watch(base, base, Some(5_000_000)).unwrap();
    assert_eq!(fs::read(base.join(WATCH_FILE)).unwrap(), b"watch 5\n");
    retire_watch(base).unwrap();
    retire_watch(base).unwrap();
    assert!(!base.join(WATCH_FILE).exists());
}
