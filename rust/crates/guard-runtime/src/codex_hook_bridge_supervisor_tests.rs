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
        let got = answer(&format!("printf '%s' '{text}'"));
        assert_eq!(got.stdout, text);
        assert!(got.usable(false));
    }
}

#[test]
fn a_crashed_killed_or_garbled_child_is_not_usable() {
    for script in [
        "exit 101",
        "exit 0",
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

#[test]
fn a_shorter_permission_request_timeout_bounds_its_own_child() {
    let timeouts = [
        ("PreToolUse".to_owned(), 605),
        ("PermissionRequest".to_owned(), 30),
    ];
    assert_eq!(
        event_limit("PreToolUse", &timeouts),
        Duration::from_secs(600)
    );
    assert_eq!(
        event_limit("PermissionRequest", &timeouts),
        Duration::from_secs(25)
    );
    assert_eq!(input_limit(&timeouts), Duration::from_secs(25));
}

#[test]
fn the_browser_wait_ends_before_the_child_is_ended() {
    let start = Instant::now();
    for seconds in [1, 2, 3, 6, 8, 10, 12, 28, 40, 41, 123, 603] {
        let budget = Duration::from_secs(seconds);
        let wait = crate::codex_hook_bridge::approval_deadline(start, budget) - start;
        let spare = child_limit(budget).saturating_sub(wait);
        assert!(
            spare >= ANSWER_MARGIN.min(budget / 4),
            "{seconds}: {spare:?}"
        );
    }
}

#[test]
fn framed_input_is_read_back_without_the_pipe_closing() {
    let mut sent = framed(b"{\"a\":1}");
    sent.extend_from_slice(b"never read");
    assert_eq!(read_framed(&mut sent.as_slice()).unwrap(), b"{\"a\":1}");
    assert!(read_framed(&mut &b"x\n"[..]).is_err());
    assert!(read_framed(&mut &b"5\nab"[..]).is_err());
}

#[test]
fn a_child_sees_its_input_pipe_stay_open_while_it_runs() {
    // `read` returns only on a line or a closed pipe; an open pipe leaves the
    // child waiting until the limit ends it.
    let got = supervise(
        shell("read line; read more; printf '{}'"),
        b"one\n".to_vec(),
        Duration::from_millis(400),
    );
    assert_eq!(got, Err(Failure::Timeout));
}
