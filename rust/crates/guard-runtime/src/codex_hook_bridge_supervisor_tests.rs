//! The supervisor against children that fail in each way Codex would let
//! through, and against healthy answers.

use super::*;

const ALLOW: &str = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse"}}"#;
const DENY: &str = r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"no"}}"#;

fn shell(script: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", script]);
    command
}

fn answer(script: &str) -> Answer {
    supervise(shell(script), b"{}".to_vec(), Duration::from_secs(10)).unwrap()
}

#[test]
fn healthy_answers_pass_through_unchanged() {
    for text in [ALLOW, DENY] {
        let got = answer(&format!("cat >/dev/null; printf '%s' '{text}'"));
        assert_eq!(got.stdout, text);
        assert!(got.usable(false));
    }
}

#[test]
fn a_crashed_killed_or_garbled_child_is_not_usable() {
    for script in [
        "exit 101",
        "kill -9 $$",
        "kill -ABRT $$",
        "printf '{\"hookSpec'",
        "printf nonsense",
        &format!("printf '%s' '{ALLOW}'; exit 1"),
    ] {
        assert!(!answer(script).usable(false), "{script}");
    }
    assert!(answer(&format!("printf '%s' '{DENY}'; exit 1")).usable(true));
}

#[test]
fn a_child_that_does_not_answer_is_ended_at_the_limit() {
    let started = Instant::now();
    let got = supervise(
        shell("exec sleep 30"),
        Vec::new(),
        Duration::from_millis(300),
    );
    assert_eq!(got, Err(Failure::Timeout));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_process_left_holding_the_output_does_not_hold_the_answer() {
    let started = Instant::now();
    let got = answer(&format!("printf '%s' '{ALLOW}'; sleep 5 & exit 0"));
    assert_eq!(got.stdout, ALLOW);
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[test]
fn input_the_child_never_reads_does_not_block_the_supervisor() {
    let got = supervise(
        shell("printf '{}'"),
        vec![b'x'; 1_000_000],
        Duration::from_secs(10),
    )
    .unwrap();
    assert_eq!(got.stdout, "{}");
}

#[test]
fn the_limit_ends_before_the_hook_does() {
    assert_eq!(
        child_limit(Duration::from_secs(603)),
        Duration::from_secs(600)
    );
    assert_eq!(child_limit(Duration::from_secs(8)), Duration::from_secs(6));
}

#[test]
fn only_events_that_can_stop_a_call_are_supervised() {
    let event =
        |name: &str| stopping_event(format!(r#"{{"hook_event_name":"{name}"}}"#).as_bytes());
    assert_eq!(event("PreToolUse").as_deref(), Some("PreToolUse"));
    assert!(event("PermissionRequest").is_some());
    assert_eq!(event("Stop"), None);
    assert_eq!(event("PostToolUse"), None);
}
