use std::path::PathBuf;

use guard_contracts::{
    PreToolActionTypeV1, PreToolActionV1, PreToolOperationV1, PRE_TOOL_ACTION_V1_SCHEMA,
};
use rusqlite::Connection;
use serde_json::json;

use super::super::control::{apply, Cause, Change};
use super::super::{now_unix, open};
use super::*;

const HARNESS: &str = "claude-code";

fn home(tag: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!("hg-live-hook-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let home = crate::test_paths::real(home);
    #[cfg(windows)]
    crate::resident_state::protect_windows_private_path(&home, true, &home).unwrap();
    Connection::open(home.join(STORE_FILE_NAME)).unwrap();
    home
}

fn navigation(session: &str) -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": session,
        "tool_name": "mcp__playwright__browser_navigate",
        "tool_input": {"url": "https://docs.example/start?q=typed"},
    })
}

fn envelope(home: &Path, payload: Value, recording_only: bool) -> GuardHookEnvelopeV2 {
    serde_json::from_value(json!({
        "schema": "guard-hook-envelope.v2",
        "harness": HARNESS,
        "event": "PreToolUse",
        "raw_payload": payload,
        "policy_generation": 1,
        "policy_snapshot": {},
        "source": {
            "cwd": home,
            "home_dir": home,
            "guard_home": home,
            "source_ref_external_allowed": false,
        },
        "recording_only": recording_only,
    }))
    .unwrap()
}

fn result(action: &str) -> PreToolResultV1 {
    PreToolResultV1 {
        schema: "guard-pre-tool-result.v1".into(),
        version: 1,
        authority: "rust".into(),
        action: PreToolActionV1 {
            schema: PRE_TOOL_ACTION_V1_SCHEMA.into(),
            version: 1,
            harness: HARNESS.into(),
            event: "PreToolUse".into(),
            action_type: PreToolActionTypeV1::McpTool,
            operation: PreToolOperationV1::Call,
            bounded: true,
            sensitive_target: false,
        },
        decision: if action == "allow" { "allow" } else { "deny" }.into(),
        policy_action: action.into(),
        minimum_action: action.into(),
        reason_code: "native_test".into(),
        reason: "native test".into(),
        explicitly_benign: action == "allow",
        command_extensions: None,
        prompt_risk_classes: Vec::new(),
    }
}

fn change(home: &Path, session: &str, change: Change<'_>) {
    let payload = navigation(session);
    let key = session_ref_digest(HARNESS, payload.as_object().unwrap()).unwrap();
    // A step recorded a moment ago is still being written in the background, and
    // a slow disk can hold the store longer than one caller waits for it.
    super::super::call::flush_records_for_test();
    let store = open(home).unwrap();
    apply(&store.connection, &key, HARNESS, change, now_unix()).unwrap();
}

#[test]
fn a_stop_mid_task_leaves_no_browser_call_of_that_session_allowed() {
    let home = home("stop");
    let decide = |session: &str, action: &str, watch: bool| {
        apply_to_envelope(
            &envelope(&home, navigation(session), watch),
            HARNESS,
            result(action),
        )
    };
    assert_eq!(decide("task", "allow", false).decision, "allow");
    change(&home, "task", Change::Stop);
    for (action, watch) in [("allow", false), ("allow", true), ("review", false)] {
        let held = decide("task", action, watch);
        assert_eq!(held.minimum_action, "block", "{action} {watch}");
        assert_eq!(held.decision, "deny");
        assert_eq!(held.reason_code, control::STOPPED_REASON);
        assert_eq!(held.reason, control::STOPPED_LINE);
        assert!(!held.explicitly_benign);
    }
    // Continue does not undo a stop, and another session keeps its browser.
    change(&home, "task", Change::Continue);
    assert_eq!(decide("task", "allow", false).minimum_action, "block");
    assert_eq!(decide("other", "allow", false).decision, "allow");
}

#[test]
fn a_deferred_strip_observation_keeps_the_same_outcome() {
    let home = home("observation-order");
    let decide = |action: &str, watch: bool| {
        evaluate_for_envelope(
            &envelope(&home, navigation("task"), watch),
            HARNESS,
            result(action),
        )
    };
    assert!(matches!(
        decide("allow", false).1,
        Some(Observation::Acted(_))
    ));
    assert!(matches!(
        decide("block", false).1,
        Some(Observation::Blocked(_))
    ));
    assert!(decide("review", false).1.is_none());
    assert!(matches!(
        decide("review", true).1,
        Some(Observation::Acted(_))
    ));
    change(&home, "task", Change::Stop);
    let (verdict, observation) = decide("allow", true);
    assert_eq!(verdict.reason_code, control::STOPPED_REASON);
    assert!(matches!(observation, Some(Observation::Refused(_))));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn watch_records_a_running_session_and_enforces_a_held_one() {
    let home = home("watch");
    let recorded = |payload: Value, watch: bool| {
        only_recorded(&envelope(&home, payload, watch), HARNESS, "PreToolUse")
    };
    let shell = json!({
        "session_id": "task",
        "tool_name": "Bash",
        "tool_input": {"command": "git status"},
    });
    assert!(recorded(navigation("task"), true));
    change(&home, "task", Change::Stop);
    assert!(!recorded(navigation("task"), true));
    assert!(recorded(navigation("other"), true));
    assert!(recorded(shell, true), "Watch still records other tools");
    assert!(!recorded(navigation("other"), false));
}

#[test]
fn the_daemon_answers_a_held_session_in_watch_with_a_block() {
    let answer = |stopped: bool| {
        let mut asked = crate::edge::tests::envelope("PreToolUse", navigation("task"));
        asked.recording_only = true;
        let home = PathBuf::from(&asked.source.guard_home);
        Connection::open(home.join(STORE_FILE_NAME)).unwrap();
        if stopped {
            change(&home, "task", Change::Stop);
        }
        let bytes = crate::edge::tests::evaluate_isolated(asked).unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    let held = answer(true);
    assert_eq!(held["recording_only_response"], false);
    assert_eq!(held["result"]["reason_code"], control::STOPPED_REASON);
    assert_eq!(held["result"]["minimum_action"], "block");
    let running = answer(false);
    assert_ne!(running["result"]["reason_code"], control::STOPPED_REASON);
}

#[test]
fn a_pause_holds_until_the_user_continues() {
    let home = home("pause");
    let payload = navigation("task");
    let held = || held(&home, HARNESS, payload.as_object().unwrap()).map(|(code, _)| code);
    let pause = Change::Pause {
        cause: Cause::User,
        site: None,
    };
    change(&home, "task", pause);
    assert_eq!(held(), Some(control::PAUSED_REASON));
    change(&home, "task", Change::Continue);
    assert_eq!(held(), None);
}

#[test]
fn only_browser_calls_of_a_named_session_are_held() {
    let home = home("scope");
    change(&home, "task", Change::Stop);
    let held = |payload: Value| held(&home, HARNESS, payload.as_object().unwrap());
    let shell = json!({
        "session_id": "task",
        "tool_name": "Bash",
        "tool_input": {"command": "git status"},
    });
    assert_eq!(held(shell), None);
    let mut unnamed = navigation("task");
    unnamed.as_object_mut().unwrap().remove("session_id");
    assert_eq!(held(unnamed), None);
}

#[test]
fn a_store_that_cannot_be_read_refuses_the_call() {
    let home = home("unreadable");
    std::fs::write(home.join(STORE_FILE_NAME), b"not a database, only text").unwrap();
    let payload = navigation("task");
    let refused = held(&home, HARNESS, payload.as_object().unwrap());
    assert_eq!(
        refused,
        Some((control::UNREADABLE_REASON, control::UNREADABLE_LINE))
    );
}

#[test]
fn recorder_barrier_finishes_real_fixture_writes_before_cleanup() {
    let home = home("recorder-barrier");
    let observed = Call::of(
        &home,
        "fixture-session".to_owned(),
        HARNESS,
        HOOK_ROUTE,
        &json!({
            "intent": "browser.navigation",
            "target_origin": "https://docs.example",
            "profile_mode": "shared",
            "mcp_tool_name": "browser_navigate",
        }),
        &Map::new(),
        None,
    )
    .unwrap();
    observed.acted_soon();
    super::super::call::flush_records_for_test();
    {
        let store = open(&home).unwrap();
        let count: i64 = store
            .connection
            .query_row(
                "select count(*) from browser_live_actions where session_key = ?",
                ["fixture-session"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }
    std::fs::remove_dir_all(home).expect("remove drained browser recorder fixture");
}
