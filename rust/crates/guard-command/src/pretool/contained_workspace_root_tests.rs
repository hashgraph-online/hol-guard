use super::sink_plans_from;
use crate::contained_entry::write;
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const NODE_TEST: &str = "native_node_test_readonly_containment_required";

/// A native image named `name` in `directory` below `home`, and that
/// directory as a `PATH` entry ahead of the system ones. It is never run.
fn path_with(home: &Path, directory: &str, name: &str) -> String {
    let directory = home.join(directory);
    std::fs::create_dir_all(&directory).unwrap();
    let program = directory.join(name);
    std::fs::write(&program, b"\x7fELF").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    format!("{}:/usr/bin:/bin", directory.display())
}

fn environment(home: &Path, path: &str) -> GuardExecutionEnvironmentV1 {
    GuardExecutionEnvironmentV1 {
        path: path.to_owned(),
        environment_digest: "0".repeat(64),
        home: home.to_str().map(str::to_owned),
        git_config_no_system: true,
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        ..Default::default()
    }
}

fn plans(reason: &str, command: &str, cwd: &Path, home: &Path, path: &str) -> bool {
    let environment = environment(home, path);
    let _session = crate::pretool::which_on_path::session_scope(Some(&environment));
    sink_plans_from(Some(reason), Some(command), cwd.to_str(), home.to_str())
}

#[test]
fn a_profile_is_chosen_only_for_a_runtime_it_would_start() {
    let ws = workspace("runtime-profile", false);
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let node = path_with(home, ".nvm/versions/node/v20.0.0/bin", "node");
    let other_node = path_with(home, "unlisted/node", "node");
    for (reason, command) in [
        (NODE_TEST, "node --test"),
        ("native_node_tool_readonly_containment_required", "npx tsc"),
        ("native_vitest_readonly_containment_required", "npx vitest"),
    ] {
        assert!(plans(reason, command, &ws, home, &node), "{command}");
        assert!(!plans(reason, command, &ws, home, &other_node), "{command}");
    }
    let bun = path_with(home, ".bun/bin", "bun");
    let other_bun = path_with(home, "unlisted/bun", "bun");
    assert!(plans(NODE_TEST, "bun test", &ws, home, &bun));
    assert!(!plans(NODE_TEST, "bun test", &ws, home, &other_bun));
    let pytest = "native_pytest_readonly_containment_required";
    let python = path_with(home, "unlisted/python", "python3");
    assert!(!plans(pytest, "python3 -m pytest", &ws, home, &python));
    assert!(plans(
        pytest,
        "python3 -m pytest",
        &ws,
        home,
        "/usr/bin:/bin"
    ));
    // Without the session's `PATH` there is nothing to compare.
    assert!(sink_plans_from(
        Some(NODE_TEST),
        Some("node --test"),
        ws.to_str(),
        home.to_str()
    ));
}

fn decide(command: &str, cwd: &Path, home: &Path, path: &str, on: &[&str]) -> PreToolResultV1 {
    let guard_home = tempfile::tempdir().unwrap();
    write(
        guard_home.path(),
        &crate::contained_entry_tests_support::only(on),
    )
    .unwrap();
    let environment = environment(home, path);
    let controls = controls();
    let context = crate::pretool::PathContext {
        guard_home: guard_home.path().to_str(),
        ..crate::pretool::PathContext::for_session(home.to_str(), cwd.to_str(), Some(&environment))
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        context,
        Some(&environment),
    )
}

#[test]
fn an_unlisted_node_keeps_the_decision_it_would_have_had_without_a_box() {
    let ws = workspace("runtime-unlisted", true);
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let listed = path_with(home, ".nvm/versions/node/v20.0.0/bin", "node");
    let unlisted = path_with(home, "unlisted/node", "node");
    if !host() {
        return;
    }
    // The read-only profile, chosen whether or not the sandbox is on.
    let proven = decide("node --test", &ws, home, &listed, &[]);
    assert_eq!(proven.reason_code, NODE_TEST);
    let held = decide("node --test", &ws, home, &unlisted, &[]);
    assert_eq!(held.minimum_action, "review", "{}", held.reason_code);
    // The sandbox, when the user's harness has it on.
    let command = "node ../shared/tool.js";
    let entered = decide(command, &ws, home, &listed, &["claude-code"]);
    assert_eq!(entered.reason_code, CONTAINED);
    let off = decide(command, &ws, home, &unlisted, &[]);
    let on = decide(command, &ws, home, &unlisted, &["claude-code"]);
    assert_eq!(on.minimum_action, off.minimum_action);
    assert_eq!(on.reason_code, off.reason_code);
}
