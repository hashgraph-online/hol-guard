use serde_json::{json, Map, Value};

use super::*;

#[test]
fn a_policy_refusal_renders_recovery_from_the_publisher_facts() {
    const PREFIX: &str = "HOL Guard could not prepare the native policy safely.";
    for (last_error, streak, reason) in [
        (
            "native_client_timed_out",
            1,
            format!("{PREFIX} native_client_timed_out. This is usually temporary. Retry this action."),
        ),
        (
            "native_overloaded",
            4,
            format!("{PREFIX} The native runtime is not answering. Retry once more; if it still fails, ask the user to run `hol-guard repair` in a terminal."),
        ),
        (
            "native_policy_snapshot_ack_mismatch",
            6,
            format!("{PREFIX} native_policy_snapshot_ack_mismatch. Retry once. If this comes back, ask the user to run `hol-guard doctor`."),
        ),
        (
            "native_command_program_binding_mismatch",
            1,
            format!("{PREFIX} native_command_program_binding_mismatch. Guard's installed files disagree, so retrying will not clear it. Ask the user to run `hol-guard doctor`."),
        ),
        (
            "native_business_source_mutation_in_progress",
            0,
            "Guard is finishing a policy update; this action was not run. Retry after 8 seconds.".to_owned(),
        ),
        (
            "untrusted diagnostic text",
            6,
            format!("{PREFIX} This is usually temporary. Retry this action."),
        ),
    ] {
        let refused = json!({
            "reason": "Compatibility refusal.",
            "reason_code": "native_policy_not_ready",
            "policy_failure": {"last_error": last_error, "resident_failure_streak": streak},
        });
        assert_eq!(
            prepare_refusal("cursor", "PreToolUse", &refused, &Map::new(), false),
            Some(fail_safe("cursor", "PreToolUse", &reason, "native_policy_not_ready")),
        );
    }
}

#[test]
fn an_older_publisher_refusal_keeps_its_preformatted_reason() {
    let refused =
        json!({"reason": "Compatibility refusal.", "reason_code": "native_policy_not_ready"});
    assert_eq!(
        prepare_refusal("cursor", "PreToolUse", &refused, &Map::new(), false),
        Some(fail_safe(
            "cursor",
            "PreToolUse",
            "Compatibility refusal.",
            "native_policy_not_ready"
        )),
    );
}

#[test]
fn the_native_daemon_checks_the_path_harness_against_managed_installs() {
    let home = tempfile::tempdir().unwrap();
    let guard_home = crate::test_paths::real(home.path());
    let store = guard_home.join("guard.db");
    let connection = rusqlite::Connection::open(&store).unwrap();
    connection
        .execute_batch(
            "create table managed_installs (harness text primary key, active integer not null);",
        )
        .unwrap();
    let config = ReadConfig::from_line(
        &serde_json::to_vec(&json!({
            "schema": super::super::HANDSHAKE_SCHEMA,
            "auth_token": "hook-admission-test",
            "guard_home": guard_home,
            "store_path": store,
            "source": "default",
            "busy_timeout_ms": 1000,
        }))
        .unwrap(),
    )
    .unwrap();
    let reads = NativeReads::new(None);
    let cursor = Hook {
        config: &config,
        reads: &reads,
        port: 4781,
        daemon_pid: 0,
        path: "/v1/hooks/cursor",
        query: "harness=codex",
        harness: "cursor",
    };
    let selected = cursor.managed_harness();
    assert_eq!(selected, "cursor");
    assert!(!cursor.unmanaged(&selected, std::time::Instant::now()));
    connection
        .execute_batch("insert into managed_installs values ('cursor', 1), ('claude-code', 0);")
        .unwrap();
    assert!(!cursor.unmanaged(&selected, std::time::Instant::now()));
    let codex = Hook {
        path: "/v1/hooks/codex",
        harness: "codex",
        ..cursor
    };
    assert!(codex.unmanaged(&codex.managed_harness(), std::time::Instant::now()));
    let claude = Hook {
        path: "/v1/hooks/claude",
        harness: "claude",
        ..codex
    };
    assert_eq!(claude.managed_harness(), "claude-code");
    assert!(claude.unmanaged(&claude.managed_harness(), std::time::Instant::now()));
    connection
        .execute_batch(
            "drop table managed_installs; create table managed_installs (broken integer);",
        )
        .unwrap();
    assert!(!claude.unmanaged(&claude.managed_harness(), std::time::Instant::now()));
}

fn claude_bash(input: Value) -> Map<String, Value> {
    json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": input})
        .as_object()
        .unwrap()
        .clone()
}

fn policy_not_ready() -> Value {
    json!({
        "reason": "Compatibility refusal.",
        "reason_code": "native_policy_not_ready",
        "policy_failure": {"last_error": "native_approval_authority_busy", "resident_failure_streak": 0},
    })
}

fn permission(reply: &Option<Value>) -> Option<&str> {
    reply.as_ref()?["hookSpecificOutput"]["permissionDecision"].as_str()
}

#[test]
fn a_claude_session_can_repair_a_daemon_that_cannot_publish_policy() {
    let install = tempfile::tempdir().unwrap();
    crate::codex_hook_bridge::recovery::fake_install(install.path(), "exit 1");
    for command in [
        "hol-guard daemon repair",
        "hol-guard daemon status --json",
        "hol-guard doctor",
    ] {
        let payload = claude_bash(json!({"command": command, "description": "Repair Guard"}));
        let reply = prepare_refusal(
            "claude-code",
            "PreToolUse",
            &policy_not_ready(),
            &payload,
            false,
        );
        assert_eq!(permission(&reply), Some("allow"), "{command}");
    }
}

#[test]
fn a_recovery_command_keeps_its_answer_when_the_deadline_ran_out() {
    let install = tempfile::tempdir().unwrap();
    crate::codex_hook_bridge::recovery::fake_install(install.path(), "exit 1");
    let refused = policy_not_ready();
    let recovers = |harness, command| {
        let payload = claude_bash(json!({"command": command}));
        has_recovery_answer(harness, "PreToolUse", &refused, &payload)
    };
    assert!(recovers("claude-code", "hol-guard daemon repair"));
    assert!(!recovers("claude-code", "echo ok"));
    assert!(!recovers("cursor", "hol-guard daemon repair"));
}

#[test]
fn only_word_for_word_recovery_commands_pass_a_policy_refusal() {
    for input in [
        json!({"command": "echo ok"}),
        json!({"command": "hol-guard daemon repair; rm -rf ~"}),
        json!({"command": "hol-guard  daemon repair"}),
        json!({"command": "hol-guard daemon repair --guard-home /tmp/x"}),
        json!({"command": "hol-guard approvals unlock"}),
        json!({"command": "hol-guard daemon repair", "dangerouslyDisableSandbox": true}),
        json!({"command": "hol-guard daemon repair", "run_in_background": true}),
    ] {
        let payload = claude_bash(input.clone());
        let reply = prepare_refusal(
            "claude-code",
            "PreToolUse",
            &policy_not_ready(),
            &payload,
            false,
        );
        assert_eq!(permission(&reply), Some("deny"), "{input}");
    }
}

#[test]
fn a_recovery_command_keeps_a_real_verdict_and_other_harnesses_keep_the_refusal() {
    let payload = claude_bash(json!({"command": "hol-guard daemon repair"}));
    let verdict = json!({"reason": "Blocked.", "reason_code": "native_policy_rollback_detected"});
    let reply = prepare_refusal("claude-code", "PreToolUse", &verdict, &payload, false);
    assert_eq!(permission(&reply), Some("deny"));
    let reply = prepare_refusal("cursor", "PreToolUse", &policy_not_ready(), &payload, false);
    assert_ne!(permission(&reply), Some("allow"));
    let reply = prepare_refusal(
        "claude-code",
        "PermissionRequest",
        &policy_not_ready(),
        &payload,
        false,
    );
    assert_ne!(permission(&reply), Some("allow"));
}

#[test]
fn a_starting_daemon_names_the_start_on_a_refusal_without_a_verdict() {
    let install = tempfile::tempdir().unwrap();
    crate::codex_hook_bridge::recovery::fake_install(install.path(), "exit 1");
    let reply = prepare_refusal(
        "cursor",
        "PreToolUse",
        &policy_not_ready(),
        &Map::new(),
        true,
    );
    assert_eq!(
        reply,
        Some(fail_safe(
            "cursor",
            "PreToolUse",
            STARTING_REASON,
            "native_policy_not_ready"
        )),
    );
    let verdict = json!({"reason": "Blocked.", "reason_code": "native_policy_rollback_detected"});
    assert_eq!(
        prepare_refusal("cursor", "PreToolUse", &verdict, &Map::new(), true),
        Some(fail_safe(
            "cursor",
            "PreToolUse",
            "Blocked.",
            "native_policy_rollback_detected"
        )),
    );
    let payload = claude_bash(json!({"command": "hol-guard daemon repair"}));
    let reply = prepare_refusal(
        "claude-code",
        "PreToolUse",
        &policy_not_ready(),
        &payload,
        true,
    );
    assert_eq!(permission(&reply), Some("allow"));
}

#[test]
fn a_starting_daemon_renames_only_refusals_the_start_causes() {
    for code in [
        hook_scheduler::DEADLINE_EXHAUSTED,
        hook_scheduler::QUEUE_CAPACITY,
        WORKER_UNAVAILABLE_CODE,
        "native_policy_not_ready",
    ] {
        assert_eq!(
            startup_reason(true, "cause", code),
            STARTING_REASON,
            "{code}"
        );
        assert_eq!(startup_reason(false, "cause", code), "cause", "{code}");
    }
    for code in [
        MISSING_WORKDIR_CODE,
        REFERENCE_CODE,
        "native_policy_rollback_detected",
        "daemon_hook_process_guard_home_mismatch",
        "native_command_extension_evaluation_failed",
        hook_scheduler::QUEUE_BYTES,
    ] {
        assert_eq!(startup_reason(true, "cause", code), "cause", "{code}");
    }
}
