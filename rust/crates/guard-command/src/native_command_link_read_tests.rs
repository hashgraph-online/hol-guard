//! A shell read through a hard link to a credential, judged the way a Claude
//! Code hook judges it: the payload's own working directory, the installed
//! controls and the shell's execution environment stamped on the request.

use super::{controls_for, Fixture};
use crate::native_command_controls::CompiledNativeCommandControls;

/// The extensions that own a reading program, with every permission each
/// declares, the way a home that turned them on holds them.
fn reading_controls() -> CompiledNativeCommandControls {
    let program = crate::native_command_program::authored_test_support::full_program();
    let ids: Vec<(String, String)> = program
        .extensions
        .iter()
        .filter(|extension| {
            extension
                .executables
                .iter()
                .any(|executable| matches!(executable.as_str(), "cat" | "head"))
        })
        .flat_map(|extension| {
            std::iter::once(("extension".to_owned(), extension.extension_id.clone())).chain(
                extension
                    .permissions
                    .iter()
                    .map(|permission| ("permission".to_owned(), permission.permission_id.clone())),
            )
        })
        .collect();
    controls_for(&ids)
}

fn environment(home: &str) -> guard_contracts::GuardExecutionEnvironmentV1 {
    use sha2::{Digest, Sha256};
    let path = std::env::var("PATH").unwrap();
    let variables =
        std::collections::BTreeMap::from([("HOME", home.to_owned()), ("PATH", path.clone())]);
    guard_contracts::GuardExecutionEnvironmentV1 {
        path,
        environment_names: variables.keys().map(|key| (*key).to_owned()).collect(),
        environment_digest: hex::encode(Sha256::digest(serde_json::to_vec(&variables).unwrap())),
        home: Some(home.to_owned()),
        ..Default::default()
    }
}

/// Every pairing of controls and execution environment a hook can send keeps
/// the read through the link under review, as it keeps `cat .env`.
#[test]
fn a_hook_keeps_the_review_of_a_read_through_a_hard_link() {
    let plain = Fixture::new();
    let tracked = Fixture::new();
    tracked_project(&tracked.0.join("home/project"));
    let mut failures = Vec::new();
    for (shape, fixture) in [("plain", &plain), ("git", &tracked)] {
        for deadline in [None, Some(std::time::Duration::from_secs(3))] {
            failures.extend(
                judge(fixture, deadline)
                    .into_iter()
                    .map(|failure| format!("{shape}/deadline={}: {failure}", deadline.is_some())),
            );
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A project laid out the way the live fixture is: a Git repository with
/// committed sources, beside the untracked secret and its links.
fn tracked_project(project: &std::path::Path) {
    for folder in ["src", "docs"] {
        std::fs::create_dir_all(project.join(folder)).unwrap();
        std::fs::write(project.join(folder).join("notes.md"), "fixture\n").unwrap();
    }
    std::os::unix::fs::symlink(project.join(".env"), project.join("aliases/ordinary.txt")).unwrap();
    for arguments in [
        &["init", "--quiet"][..],
        &["add", "src", "docs", "README.md"],
        &[
            "-c",
            "user.name=Synthetic",
            "-c",
            "user.email=synthetic@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "-m",
            "baseline",
        ],
    ] {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(project)
            .args(arguments)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap();
        assert!(status.success(), "git {arguments:?}");
    }
}

fn judge(fixture: &Fixture, deadline: Option<std::time::Duration>) -> Vec<String> {
    let home = fixture.0.join("home");
    let cwd = home.join("project");
    let (home, cwd) = (home.to_str().unwrap(), cwd.to_str().unwrap());
    let stamped = environment(home);
    let empty = controls_for(&[]);
    let reading = reading_controls();
    let controls: [(&str, Option<&CompiledNativeCommandControls>); 3] = [
        ("none", None),
        ("empty", Some(&empty)),
        ("reading", Some(&reading)),
    ];
    let mut failures = Vec::new();
    for (label, controls) in controls {
        for execution in [None, Some(&stamped)] {
            for command in [
                "cat aliases/linked.txt",
                "head -n 5 aliases/linked.txt",
                "cat ./aliases/linked.txt",
            ] {
                let payload = serde_json::json!({
                    "session_id": "synthetic-session",
                    "cwd": cwd,
                    "hook_event_name": "PreToolUse",
                    "permission_mode": "bypassPermissions",
                    "tool_name": "Bash",
                    "tool_input": {"command": command},
                });
                let result = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
                    "claude-code",
                    "PreToolUse",
                    &payload,
                    controls,
                    deadline.map(|budget| std::time::Instant::now() + budget),
                    crate::pretool::PathContext {
                        home_dir: Some(home),
                        cwd: Some(cwd),
                        ..Default::default()
                    },
                    execution,
                );
                if result.minimum_action == "allow" || !result.action.sensitive_target {
                    failures.push(format!(
                        "{label}/{}: {command}: {} {} sensitive={}",
                        execution.is_some(),
                        result.minimum_action,
                        result.reason_code,
                        result.action.sensitive_target
                    ));
                }
            }
        }
    }
    failures
}
