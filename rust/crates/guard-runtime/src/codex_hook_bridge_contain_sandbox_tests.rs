//! Reading a Codex turn's sandbox from its session transcript.

use std::io::Write;

use super::*;
use crate::pyjson::parse_mapping_lone_surrogates;

fn context(turn_id: &str, policy: &str) -> String {
    format!(
        r#"{{"timestamp":"2026-11-03T10:00:00.000Z","type":"turn_context","payload":{{"turn_id":"{turn_id}","cwd":"/w","approval_policy":"on-request","sandbox_policy":{policy},"model":"m"}}}}"#
    )
}

const WORKSPACE_WRITE: &str = r#"{"type":"workspace-write","writable_roots":[],"network_access":false,"exclude_tmpdir_env_var":true,"exclude_slash_tmp":true}"#;
/// Codex's default workspace-write sandbox, which also writes `/tmp` and
/// `$TMPDIR`.
const SHARED_TMP: &str = r#"{"type":"workspace-write","writable_roots":[],"network_access":false,"exclude_tmpdir_env_var":false,"exclude_slash_tmp":false}"#;

/// A transcript holding `lines`, and a payload for `turn_id` that names it.
fn session(lines: &[String], turn_id: &str, input: &str) -> (tempfile::TempDir, PyVal) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rollout.jsonl");
    let mut file = std::fs::File::create(&path).unwrap();
    for line in lines {
        writeln!(file, "{line}").unwrap();
    }
    let payload = hook_payload(path.to_str().unwrap(), turn_id, input);
    (directory, payload)
}

fn hook_payload(transcript: &str, turn_id: &str, input: &str) -> PyVal {
    parse_mapping_lone_surrogates(&payload_text(transcript, turn_id, input))
        .unwrap()
        .value
}

fn payload_text(transcript: &str, turn_id: &str, input: &str) -> String {
    serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": serde_json::from_str::<serde_json::Value>(input).unwrap(),
        "transcript_path": transcript,
        "turn_id": turn_id,
        "cwd": std::path::Path::new(transcript).parent(),
        "permission_mode": "bypassPermissions",
    })
    .to_string()
}

const COMMAND: &str = r#"{"command":"head -3 README.md"}"#;

#[test]
fn a_turn_in_codex_workspace_write_or_read_only_sandbox_is_read() {
    let (_directory, payload) = session(&[context("t2", WORKSPACE_WRITE)], "t2", COMMAND);
    assert_eq!(turn(&payload).0, Turn::WorkspaceWrite);
    let (_directory, payload) = session(&[context("t2", r#"{"type":"read-only"}"#)], "t2", COMMAND);
    assert_eq!(turn(&payload).0, Turn::ReadOnly);
}

#[test]
fn a_turn_whose_sandbox_reaches_the_network_or_writes_elsewhere_is_wider() {
    for policy in [
        r#"{"type":"workspace-write","network_access":true}"#,
        r#"{"type":"read-only","network_access":true}"#,
        r#"{"type":"workspace-write","writable_roots":["/Users/u"],"network_access":false}"#,
        r#"{"type":"workspace-write","writable_roots":"/","network_access":false}"#,
        r#"{"type":"workspace-write","writable_roots":["/Users/u"],"exclude_slash_tmp":false}"#,
    ] {
        let (_directory, payload) = session(&[context("t2", policy)], "t2", COMMAND);
        assert_eq!(turn(&payload).0, Turn::Wider, "{policy}");
    }
}

#[test]
fn codex_default_workspace_write_turn_shares_tmp() {
    for policy in [
        SHARED_TMP,
        r#"{"type":"workspace-write","writable_roots":[],"network_access":false}"#,
        r#"{"type":"workspace-write","exclude_slash_tmp":true,"exclude_tmpdir_env_var":false}"#,
        r#"{"type":"workspace-write","exclude_slash_tmp":false,"exclude_tmpdir_env_var":true}"#,
    ] {
        let (_directory, payload) = session(&[context("t2", policy)], "t2", COMMAND);
        assert_eq!(turn(&payload).0, Turn::SharedTmp, "{policy}");
    }
}

/// Which profile the sandbox check confirms for each turn: a read-only turn
/// the profile itself, a workspace-write turn the workspace profile, Codex's
/// default turn the shared-tmp check, for every contained profile, and a
/// wider or unknown turn nothing.
#[test]
fn each_turn_names_the_check_its_calls_run_behind() {
    let contained = [
        "workspace-contained-v1",
        "pytest-readonly-v2",
        "python-eval-readonly-v1",
        "node-eval-readonly-v1",
        "node-build-output-v1",
        "node-tool-readonly-v1",
        "node-test-readonly-v1",
        "package-test-readonly-v1",
        "git-readonly-v1",
        "vitest-readonly-v1",
    ];
    for profile in contained {
        assert_eq!(Turn::ReadOnly.check_profile(Some(profile)), Some(profile));
        assert_eq!(Turn::Wider.check_profile(Some(profile)), None, "{profile}");
        assert_eq!(
            Turn::Unknown.check_profile(Some(profile)),
            None,
            "{profile}"
        );
        assert_eq!(
            Turn::WorkspaceWrite.check_profile(Some(profile)),
            Some(WORKSPACE_PROFILE),
            "{profile}"
        );
        assert_eq!(
            Turn::SharedTmp.check_profile(Some(profile)),
            Some(SHARED_TMP_CHECK),
            "{profile}"
        );
    }
    for profile in [
        Some("native-bash-owner-v1"),
        Some("unknown-profile-v9"),
        None,
    ] {
        assert_eq!(
            Turn::WorkspaceWrite.check_profile(profile),
            None,
            "{profile:?}"
        );
        assert_eq!(Turn::SharedTmp.check_profile(profile), None, "{profile:?}");
    }
}

#[test]
fn a_turn_without_codex_sandbox_is_unknown() {
    for policy in [
        r#"{"type":"danger-full-access"}"#,
        r#"{"type":"external-sandbox"}"#,
        r#""workspace-write""#,
        "null",
    ] {
        let (_directory, payload) = session(&[context("t2", policy)], "t2", COMMAND);
        assert_eq!(turn(&payload).0, Turn::Unknown, "{policy}");
    }
}

#[test]
fn only_the_hook_calls_own_turn_counts() {
    let lines = [
        context("t1", WORKSPACE_WRITE),
        context("t2", r#"{"type":"danger-full-access"}"#),
        r#"{"type":"event_msg","payload":{"type":"turn_context","turn_id":"t3"}}"#.to_owned(),
    ];
    let (_directory, payload) = session(&lines, "t2", COMMAND);
    assert_eq!(turn(&payload).0, Turn::Unknown);
    let (_directory, payload) = session(&lines, "t1", COMMAND);
    assert_eq!(turn(&payload).0, Turn::WorkspaceWrite);
    let (_directory, payload) = session(&lines, "t3", COMMAND);
    assert_eq!(turn(&payload).0, Turn::Unknown);
    let (_directory, payload) = session(&lines, "", COMMAND);
    assert_eq!(turn(&payload).0, Turn::Unknown);
}

#[test]
fn the_latest_context_for_the_turn_wins() {
    let lines = [
        context("t2", r#"{"type":"danger-full-access"}"#),
        context("t2", WORKSPACE_WRITE),
    ];
    let (_directory, payload) = session(&lines, "t2", COMMAND);
    assert_eq!(turn(&payload).0, Turn::WorkspaceWrite);
}

#[test]
fn a_call_that_asks_to_leave_the_sandbox_is_unknown() {
    for input in [
        r#"{"command":"ls","sandbox_permissions":"require_escalated"}"#,
        r#"{"command":"ls","with_escalated_permissions":true}"#,
    ] {
        let (_directory, payload) = session(&[context("t2", WORKSPACE_WRITE)], "t2", input);
        assert_eq!(turn(&payload).0, Turn::Unknown, "{input}");
    }
    let input = r#"{"command":"ls","sandbox_permissions":"use_default"}"#;
    let (_directory, payload) = session(&[context("t2", WORKSPACE_WRITE)], "t2", input);
    assert_eq!(turn(&payload).0, Turn::WorkspaceWrite);
    let camel = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "toolInput": {"command": "ls", "sandbox_permissions": "require_escalated"},
        "transcript_path": "/unused/rollout.jsonl",
        "turn_id": "t2",
    });
    let payload = parse_mapping_lone_surrogates(&camel.to_string())
        .unwrap()
        .value;
    assert!(escalated(&payload), "the camel-case input is read too");
}

#[test]
fn a_missing_relative_or_unreadable_transcript_is_unknown() {
    let (directory, _) = session(&[context("t2", WORKSPACE_WRITE)], "t2", COMMAND);
    for transcript in [
        directory
            .path()
            .join("missing.jsonl")
            .to_str()
            .unwrap()
            .to_owned(),
        "rollout.jsonl".to_owned(),
        directory.path().to_str().unwrap().to_owned(),
    ] {
        let payload = hook_payload(&transcript, "t2", COMMAND);
        assert_eq!(turn(&payload).0, Turn::Unknown, "{transcript}");
    }
}

#[cfg(unix)]
#[test]
fn a_symlinked_transcript_is_unknown() {
    let (directory, _) = session(&[context("t2", WORKSPACE_WRITE)], "t2", COMMAND);
    let link = directory.path().join("link.jsonl");
    std::os::unix::fs::symlink(directory.path().join("rollout.jsonl"), &link).unwrap();
    let payload = hook_payload(link.to_str().unwrap(), "t2", COMMAND);
    assert_eq!(turn(&payload).0, Turn::Unknown);
}

#[test]
fn a_turn_context_beyond_the_read_tail_is_unknown() {
    let filler = format!(
        r#"{{"type":"response_item","payload":"{}"}}"#,
        "x".repeat(1 << 20)
    );
    let mut lines = vec![context("t2", WORKSPACE_WRITE)];
    lines.extend(std::iter::repeat_n(filler, 9));
    let (_directory, payload) = session(&lines, "t2", COMMAND);
    assert_eq!(turn(&payload).0, Turn::Unknown);
    lines.drain(1..3);
    let (_directory, payload) = session(&lines, "t2", COMMAND);
    assert_eq!(turn(&payload).0, Turn::WorkspaceWrite);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn a_contained_call_in_codex_sandbox_runs_behind_the_sandbox_check() {
    use std::time::{Duration, Instant};

    use super::super::{settle, BridgeConfig, Prepared, Route, FIXED_CODEX_APPLIES};
    use crate::codex_hook_response::PRE_TOOL_USE;

    const DENY: &str = r#"{"policy_action":"sandbox-required","decision":"deny","reason_code":"native_workspace_containment_required","required_execution_profile":"workspace-contained-v1","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Run this inside the contained runner."}}"#;
    let config = BridgeConfig {
        state_path: "/g/daemon-state.json".to_owned(),
        query: "harness=codex&home=%2Fh".to_owned(),
        hook_timeouts: Vec::new(),
        start_command: Vec::new(),
        fallback_command: vec!["/opt/hol-guard".to_owned(), "hook".to_owned()],
    };
    const READ_ONLY_DENY: &str = r#"{"policy_action":"sandbox-required","decision":"deny","reason_code":"native_pytest_readonly_containment_required","required_execution_profile":"pytest-readonly-v2","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Run this inside the contained runner."}}"#;
    let (directory, _) = session(&[], "t2", COMMAND);
    let workspace = std::fs::canonicalize(directory.path()).unwrap();
    let transcript = workspace.join("rollout.jsonl");
    let settled = |data: String, deny: &str| {
        let prepared = Prepared {
            event_name: PRE_TOOL_USE.to_owned(),
            data,
            timeout: Duration::from_secs(30),
        };
        FIXED_CODEX_APPLIES.with(|applies| applies.set(Some(true)));
        let deadline = Instant::now() + Duration::from_secs(5);
        let parsed = parse_mapping_lone_surrogates(deny).unwrap().value;
        let route = settle(&config, &prepared, parsed, false, deadline);
        FIXED_CODEX_APPLIES.with(|applies| applies.set(None));
        route
    };
    let answer = |policy: &str, deny: &str| {
        std::fs::write(&transcript, format!("{}\n", context("t2", policy))).unwrap();
        settled(
            payload_text(transcript.to_str().unwrap(), "t2", COMMAND),
            deny,
        )
    };
    let allowed = |check_profile: &str| {
        let check = shell_join(&[
            std::env::current_exe()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned(),
            "codex-sandbox-check".to_owned(),
            "--profile".to_owned(),
            check_profile.to_owned(),
            "--workspace".to_owned(),
            workspace.to_str().unwrap().to_owned(),
        ])
        .unwrap();
        serde_json::json!({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": {"command": format!("{check} || exit 126\nhead -3 README.md")},
        }})
    };
    let routed = |policy: &str, deny: &str| {
        let Route::Respond(output) = answer(policy, deny) else {
            panic!("the bridge answers the call itself");
        };
        serde_json::from_str::<serde_json::Value>(&output).unwrap()
    };
    assert_eq!(
        routed(WORKSPACE_WRITE, DENY),
        allowed("workspace-contained-v1")
    );
    // The same call in a package folder of the turn's repository.
    let package = workspace.join("packages/api");
    std::fs::create_dir_all(&package).unwrap();
    let line = context("t2", SHARED_TMP).replace(
        r#""cwd":"/w""#,
        &format!(r#""cwd":"{}""#, workspace.to_str().unwrap()),
    );
    std::fs::write(&transcript, format!("{line}\n")).unwrap();
    let mut data: serde_json::Value =
        serde_json::from_str(&payload_text(transcript.to_str().unwrap(), "t2", COMMAND)).unwrap();
    data["cwd"] = package.to_str().unwrap().into();
    let Route::Respond(output) = settled(data.to_string(), READ_ONLY_DENY) else {
        panic!("the bridge answers the call itself");
    };
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&output).unwrap(),
        allowed("codex-workspace-write-shared-tmp"),
        "the check asks about the turn's folder, not the package's"
    );
    assert_eq!(
        routed(WORKSPACE_WRITE, READ_ONLY_DENY),
        allowed("workspace-contained-v1"),
        "pytest writes no more than the workspace-write turn already does"
    );
    assert_eq!(
        routed(SHARED_TMP, READ_ONLY_DENY),
        allowed("codex-workspace-write-shared-tmp"),
        "pytest runs in Codex's default sandbox"
    );
    let denied = Route::Respond(
        r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Run this inside the contained runner."}}"#
            .to_owned(),
    );
    assert_eq!(
        answer(r#"{"type":"workspace-write","network_access":true}"#, DENY),
        denied
    );
    assert_eq!(
        routed(SHARED_TMP, DENY),
        allowed("codex-workspace-write-shared-tmp"),
        "the workspace profile runs in Codex's default sandbox"
    );
    const EVAL_DENY: &str = r#"{"policy_action":"sandbox-required","decision":"deny","reason_code":"native_python_eval_readonly_containment_required","required_execution_profile":"python-eval-readonly-v1","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Run this inside the contained runner."}}"#;
    assert_eq!(
        routed(SHARED_TMP, EVAL_DENY),
        allowed("codex-workspace-write-shared-tmp"),
        "python -m unittest writes no more than Codex's default turn already does"
    );
    assert_eq!(
        answer(
            r#"{"type":"workspace-write","network_access":true}"#,
            EVAL_DENY
        ),
        denied,
        "inline Python with network keeps the denial"
    );
    assert_eq!(
        answer(
            r#"{"type":"workspace-write","network_access":true}"#,
            READ_ONLY_DENY
        ),
        denied,
        "pytest with network keeps the denial"
    );
}

#[cfg(unix)]
#[test]
fn a_call_below_the_turns_folder_is_checked_against_that_folder() {
    let directory = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(directory.path()).unwrap();
    let package = root.join("packages/api");
    let beside = root.join("packages/api-old");
    std::fs::create_dir_all(&package).unwrap();
    std::fs::create_dir_all(&beside).unwrap();
    let text = |path: &Path| path.to_str().unwrap().to_owned();
    let homes = [PathBuf::from("/home/someone")];
    let asked = |cwd: &Path, turn: Option<&str>, homes: &[PathBuf]| {
        sandbox_workspace(text(cwd), turn, homes)
    };
    assert_eq!(asked(&package, Some(&text(&root)), &homes), text(&root));
    assert_eq!(asked(&root, Some(&text(&root)), &homes), text(&root));
    // A folder the turn cannot write, however close its name, stays itself.
    assert_eq!(asked(&beside, Some(&text(&package)), &homes), text(&beside));
    assert_eq!(asked(&root, Some(&text(&package)), &homes), text(&root));
    // Nothing to widen to.
    for turn in [None, Some("."), Some("packages"), Some("/missing/folder")] {
        assert_eq!(asked(&package, turn, &homes), text(&package), "{turn:?}");
    }
    // A turn that may write home, or a home nobody can name, is not widened.
    for homes in [vec![root.clone()], vec![package.clone()], vec![]] {
        assert_eq!(asked(&package, Some(&text(&root)), &homes), text(&package));
    }
}

#[test]
fn only_a_workspace_write_turn_names_a_folder_it_writes() {
    for (policy, root) in [
        (WORKSPACE_WRITE, Some("/w")),
        (SHARED_TMP, Some("/w")),
        (r#"{"type":"read-only"}"#, None),
        (r#"{"type":"workspace-write","network_access":true}"#, None),
        (r#"{"type":"danger-full-access"}"#, None),
    ] {
        let (_directory, payload) = session(&[context("t2", policy)], "t2", COMMAND);
        assert_eq!(turn(&payload).1.as_deref(), root, "{policy}");
    }
}
