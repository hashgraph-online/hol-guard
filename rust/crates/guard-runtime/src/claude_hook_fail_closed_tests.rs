use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use super::*;
use crate::codex_hook_fail_closed::WATCH_FILES;

/// Characters a shell would act on if a path were ever read as text.
const HOSTILE: &str = "a; touch ran; $(touch ran) $HOME & 'quote \"double\" `touch ran` 雪";
const CLAUDE: &[(&str, &str)] = &[("CLAUDECODE", "1")];
const CURSOR: &[(&str, &str)] = &[("CURSOR_VERSION", "3.1")];

/// A Guard home and program below a folder with a hostile name.
struct Setup {
    root: tempfile::TempDir,
    home: PathBuf,
    program: PathBuf,
}

impl Setup {
    fn new(body: Option<&str>, mode: u32) -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join(HOSTILE);
        let home = base.join("guard home");
        fs::create_dir_all(home.join("native-runtime")).unwrap();
        fs::write(home.join("native-runtime/policy-snapshot-v3.json"), "{}").unwrap();
        let program = base.join("guard runtime");
        let setup = Self {
            root,
            home,
            program,
        };
        if let Some(body) = body {
            setup.write_program(body, mode);
        }
        setup
    }

    fn write_program(&self, body: &str, mode: u32) {
        let next = self.program.with_extension("next");
        fs::write(&next, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&next, fs::Permissions::from_mode(mode)).unwrap();
        fs::rename(next, &self.program).unwrap();
    }

    fn watch(&self, harness: &str, line: &str) -> PathBuf {
        let (_, file) = WATCH_FILES
            .iter()
            .find(|(name, _)| *name == harness)
            .unwrap();
        let path = self.home.join("native-runtime").join(file);
        fs::write(&path, line).unwrap();
        path
    }

    fn argv(&self) -> Vec<String> {
        let config = serde_json::json!({"state_path": self.home.join("daemon-state.json")});
        vec![
            self.program.to_string_lossy().into_owned(),
            BRIDGE_COMMAND.to_owned(),
            BRIDGE_MARKER.to_owned(),
            config.to_string(),
        ]
    }

    fn command(&self, shell: &str, environment: &[(&str, &str)]) -> Command {
        let wrapped = guarded(EVENT, &self.argv());
        assert_eq!(wrapped[0], SHELL);
        let mut command = Command::new(shell);
        command
            .args(&wrapped[1..])
            .env_clear()
            .envs(environment.iter().copied())
            .env("PATH", "/usr/bin:/bin")
            .current_dir(self.root.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// The hook with an input larger than a pipe buffer, so that one left
    /// unread would break the write.
    fn run_with(&self, shell: &str, environment: &[(&str, &str)]) -> Output {
        let mut child = self.command(shell, environment).spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&vec![b'x'; 1 << 20])
            .expect("the guard must consume the hook input");
        let output = child.wait_with_output().unwrap();
        assert!(!self.root.path().join("ran").exists());
        output
    }

    fn run(&self) -> Output {
        self.run_with(SHELL, CLAUDE)
    }
}

fn stopped(output: &Output) -> bool {
    let reason = String::from_utf8_lossy(&output.stderr);
    output.status.code() == Some(2)
        && output.stdout.is_empty()
        && reason.starts_with("HOL Guard could not run its check for this action")
        && reason.lines().count() == 1
        && reason.contains("hol-guard install claude-code")
        && reason.contains(".claude folder")
        && !reason.contains("雪")
        && !reason.contains("guard home")
}

#[test]
fn a_whole_answer_passes_through_byte_for_byte() {
    for decision in ["allow", "ask", "deny"] {
        let answer = format!(
            r#"{{"hookSpecificOutput":{{"permissionDecision":"{decision}","permissionDecisionReason":"100% \\n \"q\" $HOME `x` 雪"}}}}"#
        );
        let setup = Setup::new(
            Some("cat >/dev/null; cat \"${0%/*}/answer\"; echo note >&2"),
            0o700,
        );
        fs::write(setup.program.with_file_name("answer"), &answer).unwrap();
        for shell in shells() {
            let output = setup.run_with(shell, CLAUDE);
            assert_eq!(output.status.code(), Some(0), "{shell}");
            assert_eq!(output.stdout, format!("{answer}\n").as_bytes(), "{shell}");
            assert!(output.stderr.is_empty(), "{shell}");
        }
    }
}

/// `/bin/sh`, and dash where it is a separate program.
fn shells() -> impl Iterator<Item = &'static str> {
    [SHELL, "/bin/dash"]
        .into_iter()
        .filter(|shell| Path::new(shell).exists())
}

#[test]
fn every_other_ending_stops_the_call() {
    for body in [
        "exit 0",
        "kill -9 $$",
        "kill -TERM $$",
        "exit 1",
        "exit 2",
        "printf '{}'; exit 1",
        "printf '{}'; kill -9 $$",
        "printf 'not json'",
        "printf '{\"cut\":'",
        "printf ' '",
        "printf '%s\\n' \"$0\" >&2; exit 3",
    ] {
        let setup = Setup::new(Some(body), 0o700);
        for shell in shells() {
            let output = setup.run_with(shell, CLAUDE);
            assert!(stopped(&output), "{shell} {body}: {output:?}");
        }
    }
}

#[test]
fn a_program_that_cannot_start_stops_the_call_within_the_hook_timeout() {
    for setup in [Setup::new(None, 0), Setup::new(Some("printf '{}'"), 0o600)] {
        let started = Instant::now();
        let output = setup.run();
        assert!(stopped(&output), "{output:?}");
        assert!(started.elapsed() >= Duration::from_secs(5));
        assert!(started.elapsed() < Duration::from_secs(15));
    }
}

#[test]
fn a_program_that_an_update_is_replacing_is_waited_for() {
    let setup = Setup::new(None, 0);
    let mut child = setup.command(SHELL, CLAUDE).spawn().unwrap();
    drop(child.stdin.take());
    std::thread::sleep(Duration::from_millis(1500));
    setup.write_program("printf '{\"a\":1}'", 0o700);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"{\"a\":1}\n");
}

#[test]
fn under_watch_a_broken_guard_passes_at_once() {
    for setup in [Setup::new(None, 0), Setup::new(Some("kill -9 $$"), 0o700)] {
        setup.watch("claude-code", "watch 0\n");
        let started = Instant::now();
        let output = setup.run();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}

#[test]
fn anything_but_a_current_watch_file_is_protecting() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for (line, passes) in [
        (format!("watch {}\n", now + 600), true),
        (format!("watch {}\n", now - 600), false),
        ("watch\n".to_owned(), false),
        ("watch x\n".to_owned(), false),
        ("protected 0\n".to_owned(), false),
        (String::new(), false),
    ] {
        let setup = Setup::new(Some("exit 1"), 0o700);
        setup.watch("claude-code", &line);
        let output = setup.run();
        assert_eq!(output.status.code() == Some(0), passes, "{line:?}");
        assert_eq!(stopped(&output), !passes, "{line:?}");
    }
    // Older than the policy, or with no policy beside it.
    let setup = Setup::new(Some("exit 1"), 0o700);
    let watch = setup.watch("claude-code", "watch 0\n");
    let old = fs::File::options().write(true).open(&watch).unwrap();
    old.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000))
        .unwrap();
    assert!(stopped(&setup.run()));
    setup.watch("claude-code", "watch 0\n");
    fs::remove_file(setup.home.join("native-runtime/policy-snapshot-v3.json")).unwrap();
    assert!(stopped(&setup.run()));
}

#[test]
fn each_harness_answers_to_its_own_posture() {
    let both = &[("CLAUDECODE", "1"), ("CURSOR_TRACE_ID", "t")][..];
    for (watched, environment, passes) in [
        ("claude-code", CLAUDE, true),
        ("claude-code", CURSOR, false),
        ("cursor", CURSOR, true),
        ("cursor", CLAUDE, false),
        ("cursor", both, false),
        ("cursor", &[][..], false),
        ("codex", CLAUDE, false),
    ] {
        let setup = Setup::new(Some("exit 1"), 0o700);
        setup.watch(watched, "watch 0\n");
        let output = setup.run_with(SHELL, environment);
        assert_eq!(
            output.status.code(),
            Some(if passes { 0 } else { 2 }),
            "{watched} {environment:?}"
        );
    }
}

#[test]
fn guard_knows_that_it_runs_under_the_guard() {
    let setup = Setup::new(
        Some(&format!(
            "cat >/dev/null; [ -n \"${GUARDED}\" ] && printf '{{}}'"
        )),
        0o700,
    );
    assert_eq!(setup.run().stdout, b"{}\n");
}

#[test]
fn only_the_event_that_can_stop_a_tool_call_is_guarded() {
    let setup = Setup::new(None, 0);
    let argv = setup.argv();
    let wrapped = guarded(EVENT, &argv);
    assert_eq!(wrapped[1], "-c");
    assert_eq!(wrapped[2], SCRIPT);
    assert_eq!(wrapped[3], LABEL);
    assert_eq!(
        wrapped[4],
        setup.home.join("daemon-state.json").to_str().unwrap()
    );
    assert_eq!(wrapped[5..], argv);
    for event in [
        "PermissionRequest",
        "PostToolUse",
        "UserPromptSubmit",
        "Stop",
    ] {
        assert_eq!(guarded(event, &argv), argv);
    }
    let mut other = argv.clone();
    other[1] = "claude-session-start".to_owned();
    assert_eq!(guarded(EVENT, &other), other);
}

#[test]
fn only_the_exact_guard_is_unwrapped() {
    let argv = Setup::new(None, 0).argv();
    let wrapped = guarded(EVENT, &argv);
    assert_eq!(unguarded(&wrapped), argv);
    assert_eq!(unguarded(&argv), argv);
    for index in 0..5 {
        let mut near = wrapped.clone();
        near[index].push(' ');
        assert_eq!(unguarded(&near), near);
    }
}

/// No single quote, `!` or line break, and nothing filled in when Guard is
/// installed.
#[test]
fn the_script_is_one_plain_line() {
    assert!(!SCRIPT.contains(['\'', '!', '\n']));
    assert_eq!(guarded(EVENT, &Setup::new(None, 0).argv())[2], SCRIPT);
}
