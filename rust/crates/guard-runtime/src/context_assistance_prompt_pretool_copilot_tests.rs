//! Copilot CLI drops an allowing prompt hook's context and reads only a
//! decision from `preToolUse`, so its CIGAR note rides on the first allowed
//! `postToolUse`, whose top-level `additionalContext` Copilot appends to the
//! tool result the model sees.
use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::{
    allows_pretool_context, deliver, handoff_event, prune_expired, stage, uses_handoff, PendingKey,
    PendingNote, StagedContext,
};

const NOTE: &str = "HOL Guard CIGAR mapped this request";

fn raw(cwd: &str) -> Value {
    json!({"cwd": cwd, "toolName": "bash", "toolArgs": "{}"})
}

fn context(root: &str) -> StagedContext {
    StagedContext {
        project_root: Some(PathBuf::from(root)),
        session: None,
        spans: Vec::new(),
        shown: vec!["src/lib.rs".to_owned()],
    }
}

fn post_allow() -> Value {
    json!({"policy_action": "allow", "hookSpecificOutput": {"hookEventName": "PostToolUse"}})
}

#[test]
fn copilot_hands_its_note_over_after_the_tool_runs() {
    assert!(uses_handoff("copilot"));
    assert_eq!(handoff_event("copilot"), "PostToolUse");
    assert_eq!(handoff_event("grok"), "PreToolUse");
}

#[test]
fn the_first_allowed_post_tool_reply_carries_the_note_at_the_top_level() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let cwd = "/repo-copilot-allow";
    stage(
        home,
        &raw(cwd),
        "copilot",
        Some(cwd),
        NOTE.to_owned(),
        30,
        context(cwd),
    );

    let mut reply = post_allow();
    deliver(
        &mut reply,
        &raw(cwd),
        "copilot",
        home,
        Some(cwd),
        false,
        |_| true,
    );
    assert_eq!(reply["additionalContext"], NOTE);
    // Copilot reads no decision from postToolUse; Guard adds none.
    assert!(reply["hookSpecificOutput"]
        .get("permissionDecision")
        .is_none());
    assert!(reply["hookSpecificOutput"]
        .get("additionalContext")
        .is_none());

    let mut next = post_allow();
    deliver(
        &mut next,
        &raw(cwd),
        "copilot",
        home,
        Some(cwd),
        false,
        |_| true,
    );
    assert!(
        next.get("additionalContext").is_none(),
        "the note is handed over once"
    );
}

#[test]
fn a_blocked_post_tool_reply_keeps_the_note_for_the_next_call() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let cwd = "/repo-copilot-block";
    stage(
        home,
        &raw(cwd),
        "copilot",
        Some(cwd),
        NOTE.to_owned(),
        30,
        context(cwd),
    );

    let mut blocked = json!({
        "decision": "block",
        "policy_action": "block",
        "hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": "held"}
    });
    assert!(!allows_pretool_context(&blocked, false));
    deliver(
        &mut blocked,
        &raw(cwd),
        "copilot",
        home,
        Some(cwd),
        false,
        |_| true,
    );
    assert!(blocked.get("additionalContext").is_none());

    let review =
        json!({"policy_action": "review", "hookSpecificOutput": {"hookEventName": "PostToolUse"}});
    assert!(!allows_pretool_context(&review, false));

    let mut allowed = post_allow();
    deliver(
        &mut allowed,
        &raw(cwd),
        "copilot",
        home,
        Some(cwd),
        false,
        |_| true,
    );
    assert_eq!(allowed["additionalContext"], NOTE);
}

#[test]
fn existing_post_tool_context_is_kept_ahead_of_the_note() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let cwd = "/repo-copilot-join";
    stage(
        home,
        &raw(cwd),
        "copilot",
        Some(cwd),
        NOTE.to_owned(),
        30,
        context(cwd),
    );

    let mut reply = post_allow();
    reply["policy_action"] = json!("warn");
    reply["additionalContext"] = json!("earlier context");
    deliver(
        &mut reply,
        &raw(cwd),
        "copilot",
        home,
        Some(cwd),
        false,
        |_| true,
    );
    assert_eq!(
        reply["additionalContext"],
        format!("earlier context\n\n{NOTE}")
    );
}

#[test]
fn a_copilot_note_outlasts_a_long_first_tool_run_but_grok_keeps_its_short_wait() {
    let staged_at = Instant::now();
    let entry = |harness: &str| {
        (
            PendingKey {
                guard_home: PathBuf::from("/guard-home"),
                harness: harness.to_owned(),
                scope: "cwd:/repo".to_owned(),
            },
            PendingNote {
                generation: 1,
                text: NOTE.to_owned(),
                added: 30,
                context: context("/repo"),
                staged_at,
            },
        )
    };
    let mut queue: VecDeque<_> = [entry("copilot"), entry("grok")].into_iter().collect();
    // A ten-minute build: Grok's note has expired, Copilot's still waits.
    prune_expired(&mut queue, staged_at + Duration::from_secs(10 * 60));
    let left: Vec<_> = queue.iter().map(|(key, _)| key.harness.as_str()).collect();
    assert_eq!(left, ["copilot"]);
    prune_expired(&mut queue, staged_at + Duration::from_secs(31 * 60));
    assert!(queue.is_empty());
}
