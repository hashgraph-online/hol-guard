//! A Cursor file read and its unchanged retry must share one review anchor,
//! so the Allow once the user gave for the first attempt reaches the second.

use super::review_anchor_tests::{anchor, snapshot, ReviewRequest};
use super::*;
use crate::hook_env_stamp::{environment_from, stamp_hook_input_text, Stamp};
use std::ffi::OsString;

const TRANSCRIPT: &str =
    "/home/dev/.cursor/projects/example/agent-transcripts/conversation-one.jsonl";

/// What Cursor's `beforeReadFile` hook sends for `README.md`, after the
/// adapter prepared it as a `Read` call. Only `tool_use_id` moves between
/// attempts in one conversation.
fn cursor_read(tool_use_id: &str) -> Value {
    serde_json::json!({
        "conversation_id": "conversation-one",
        "generation_id": "conversation-one",
        "session_id": "conversation-one",
        "model": "default",
        "content": "# Example fixture\n",
        "file_path": "/workspace/example/README.md",
        "attachments": [],
        "tool_use_id": tool_use_id,
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {
            "file_path": "/workspace/example/README.md",
            "path": "/workspace/example/README.md",
        },
        "cursor_version": "1.0.0",
        "workspace_roots": ["/workspace/example"],
        "transcript_path": TRANSCRIPT,
    })
}

fn variables(extra: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    [
        ("PATH", "/usr/bin:/bin"),
        ("HOME", "/home/dev"),
        ("CURSOR_PROJECT_DIR", "/workspace/example"),
        ("CURSOR_VERSION", "1.0.0"),
    ]
    .iter()
    .chain(extra)
    .map(|(name, value)| (OsString::from(name), OsString::from(value)))
    .collect()
}

/// One Cursor session's request fixture; every attempt is built from it, so
/// attempts share the guard home and workspace as Cursor's hooks do.
fn cursor_session() -> ReviewRequest {
    let mut request = envelope("PreToolUse", Value::Null);
    request.harness = "cursor".into();
    ReviewRequest(request)
}

/// The request the daemon evaluates for one attempt: the bridge's stamped
/// payload, with the stamp also carried as the source's execution environment.
fn attempt(
    session: &ReviewRequest,
    payload: &Value,
    environment: &[(OsString, OsString)],
) -> GuardHookEnvelopeV2 {
    let Stamp::Text(stamped) = stamp_hook_input_text(
        &payload.to_string(),
        &environment_from(environment.iter().cloned()),
    ) else {
        panic!("stamp the Cursor read");
    };
    let raw_payload: Value = serde_json::from_str(&stamped).expect("stamped payload is JSON");
    let mut request = session.0.clone();
    request.source.execution_environment = Some(
        serde_json::from_value(raw_payload["guard_execution_environment"].clone())
            .expect("stamp is an execution environment"),
    );
    request.raw_payload = raw_payload;
    request
}

/// Cursor exports `CURSOR_TRANSCRIPT_PATH` only once the conversation's
/// transcript exists: the first read of a new conversation runs its hook
/// without it, and the retry the approval unblocks runs with it. That
/// bookkeeping variable must not give the retry another anchor.
#[test]
fn anchor_reaches_a_cursor_read_retry_after_the_transcript_appears() {
    let published = snapshot();
    let session = cursor_session();
    let first = attempt(&session, &cursor_read("call-first"), &variables(&[]));
    let retry = attempt(
        &session,
        &cursor_read("call-retry"),
        &variables(&[("CURSOR_TRANSCRIPT_PATH", TRANSCRIPT)]),
    );
    assert_eq!(anchor(&retry, &published), anchor(&first, &published));
}

/// The rest of the environment stays committed: a retry under another
/// variable, or another value of one, is another request, and so is a read
/// of another file.
#[test]
fn anchor_still_moves_with_the_cursor_hook_environment() {
    let published = snapshot();
    let session = cursor_session();
    let first = attempt(&session, &cursor_read("call-first"), &variables(&[]));
    let baseline = anchor(&first, &published);
    let added = attempt(
        &session,
        &cursor_read("call-retry"),
        &variables(&[("GIT_SSH_COMMAND", "ssh -i /home/dev/.ssh/other")]),
    );
    assert_ne!(anchor(&added, &published), baseline);
    let mut changed = variables(&[]);
    changed[0].1 = OsString::from("/opt/other/bin:/usr/bin:/bin");
    let changed = attempt(&session, &cursor_read("call-retry"), &changed);
    assert_ne!(anchor(&changed, &published), baseline);
    let mut payload = cursor_read("call-retry");
    payload["tool_input"]["file_path"] = serde_json::json!("/workspace/example/.env");
    payload["tool_input"]["path"] = serde_json::json!("/workspace/example/.env");
    payload["file_path"] = serde_json::json!("/workspace/example/.env");
    let other_file = attempt(&session, &payload, &variables(&[]));
    assert_ne!(anchor(&other_file, &published), baseline);
}
