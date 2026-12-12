use std::path::Path;

use guard_contracts::{
    GuardHookEnvelopeV2, GuardHookSourceMetadataV2, GUARD_HOOK_ENVELOPE_V2_SCHEMA,
};
use serde_json::json;

use super::super::{apply, let_through, session_folder, LOOP_PRIORS};
use super::DirectAttempt;

const COMMAND: &str = "git diff --stat";

fn allowed() -> guard_contracts::PreToolResultV1 {
    let result = guard_command::pretool::evaluate_pre_tool_envelope(
        "claude-code",
        "PreToolUse",
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": "/tmp",
            "tool_input": {"command": "ls"}
        }),
    );
    assert!(let_through(&result));
    result
}

/// The hook for one `git diff --stat` call. The resident names the folder it
/// settled and no request id; the daemon names the folder as the hook spelled
/// it and the request it answers.
fn envelope(folder: &Path, guard_home: &Path, request: Option<String>) -> GuardHookEnvelopeV2 {
    envelope_running(folder, guard_home, request, COMMAND)
}

fn envelope_running(
    folder: &Path,
    guard_home: &Path,
    request: Option<String>,
    command: &str,
) -> GuardHookEnvelopeV2 {
    GuardHookEnvelopeV2 {
        schema: GUARD_HOOK_ENVELOPE_V2_SCHEMA.to_owned(),
        request_id: request,
        harness: "claude-code".to_owned(),
        event: "PreToolUse".to_owned(),
        raw_payload: json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "session_id": "loop-session",
        }),
        deadline_budget_ms: Some(1_000),
        policy_generation: 1,
        policy_snapshot: serde_json::Value::Null,
        source: GuardHookSourceMetadataV2 {
            cwd: Some(folder.to_str().unwrap().to_owned()),
            home_dir: "/user/home".to_owned(),
            guard_home: guard_home.to_str().unwrap().to_owned(),
            source_ref_external_allowed: false,
            execution_environment: None,
        },
        recording_only: false,
        local_cli_rules: None,
        observe_local_cli: false,
        record_receipt: false,
        record_activity: false,
        post_tool_evidence_ack: false,
        record_pre_tool_activity: false,
        structured_output_config: None,
        containment_sink: None,
    }
}

fn stopped(envelope: &GuardHookEnvelopeV2) -> bool {
    let result = apply(envelope, None, ("PreToolUse", "claude-code"), allowed());
    !let_through(&result)
}

/// A workspace reached through a symbolic link, as `/tmp` is on macOS.
struct Workspace {
    _root: tempfile::TempDir,
    settled: std::path::PathBuf,
    spelled: std::path::PathBuf,
    guard_home: std::path::PathBuf,
}

fn workspace() -> Workspace {
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let spelled = root.path().join("link");
    std::os::unix::fs::symlink(&real, &spelled).unwrap();
    let guard_home = root.path().join("guard-home");
    std::fs::create_dir(&guard_home).unwrap();
    Workspace {
        settled: std::fs::canonicalize(&real).unwrap(),
        spelled,
        guard_home,
        _root: root,
    }
}

#[test]
fn a_symbolic_link_names_the_same_session_folder() {
    let space = workspace();
    assert_eq!(
        session_folder(space.spelled.to_str().unwrap()),
        session_folder(space.settled.to_str().unwrap())
    );
    assert_eq!(session_folder("/no/such/folder"), "/no/such/folder");
}

#[test]
fn a_deferred_direct_answer_leaves_the_count_to_the_daemon() {
    let space = workspace();
    let mut stops = Vec::new();
    for step in 0..=LOOP_PRIORS {
        let attempt = DirectAttempt::begin();
        // The resident counts the call, then defers, for instance when a read
        // probe runs out of its budget, so its answer is dropped.
        stopped(&envelope(&space.settled, &space.guard_home, None));
        attempt.deferred();
        let daemon = envelope(
            &space.spelled,
            &space.guard_home,
            Some(format!("request-{step}")),
        );
        stops.push(stopped(&daemon));
    }
    // Each call is counted once: the sixth is stopped, never an earlier one.
    let mut expected = vec![false; LOOP_PRIORS];
    expected.push(true);
    assert_eq!(stops, expected);
}

#[test]
fn an_answered_direct_call_keeps_its_count() {
    let space = workspace();
    let mut stops = Vec::new();
    for _ in 0..=LOOP_PRIORS {
        let attempt = DirectAttempt::begin();
        stops.push(stopped(&envelope(&space.settled, &space.guard_home, None)));
        attempt.answered();
    }
    let mut expected = vec![false; LOOP_PRIORS];
    expected.push(true);
    assert_eq!(stops, expected);
}

#[test]
fn a_deferral_keeps_calls_another_hook_counted_meanwhile() {
    let space = workspace();
    for step in 1..LOOP_PRIORS {
        let daemon = envelope(
            &space.spelled,
            &space.guard_home,
            Some(format!("request-{step}")),
        );
        assert!(!stopped(&daemon));
    }
    let attempt = DirectAttempt::begin();
    assert!(!stopped(&envelope(&space.settled, &space.guard_home, None)));
    // Another worker answers a different command while this attempt runs.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let other = envelope_running(
                &space.spelled,
                &space.guard_home,
                Some("request-other".to_owned()),
                "pwd",
            );
            assert!(!stopped(&other));
        });
    });
    attempt.deferred();
    // The daemon counts the deferred call after `pwd`, which broke the
    // streak, so neither it nor the next run of the command is a loop.
    for step in ["request-deferred", "request-next"] {
        let daemon = envelope(&space.spelled, &space.guard_home, Some(step.to_owned()));
        assert!(!stopped(&daemon));
    }
}

#[test]
fn a_call_outside_a_direct_attempt_is_never_put_back() {
    let space = workspace();
    for step in 0..LOOP_PRIORS {
        let daemon = envelope(
            &space.spelled,
            &space.guard_home,
            Some(format!("request-{step}")),
        );
        assert!(!stopped(&daemon));
    }
    // A direct attempt that defers with nothing noted restores nothing.
    DirectAttempt::begin().deferred();
    let daemon = envelope(
        &space.spelled,
        &space.guard_home,
        Some("request-last".to_owned()),
    );
    assert!(stopped(&daemon));
}
