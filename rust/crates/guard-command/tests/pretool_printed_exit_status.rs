//! An exit status kept in a variable and printed, compared or returned, as in
//! `make build; rc=$?; echo "rc=$rc"; exit $rc`, is decided like the command
//! without the report.

use crate::git_helper_fixture::github_controls;
use serde_json::json;
use std::path::{Path, PathBuf};

fn fixture(label: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/printed-exit-status-fixtures")
        .join(format!("{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for folder in ["home/project/src", "home/project/logs", "home/.ssh"] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    for file in ["src/one.ts", "src/two.ts", "notes.md", "Makefile", "0"] {
        std::fs::write(root.join("home/project").join(file), "x\n").unwrap();
    }
    std::fs::write(root.join("home/.ssh/id_ed25519"), "fixture\n").unwrap();
    std::fs::canonicalize(root).unwrap()
}

fn decision(root: &Path, harness: &str, command: &str) -> (String, String) {
    let home = root.join("home");
    let cwd = home.join("project");
    let result = guard_command::pretool::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&github_controls("enabled")),
        None,
        home.to_str(),
        cwd.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

/// Without a workspace sandbox no sink's shell reads the array.
#[cfg(not(unix))]
fn shell_reads_pipestatus() -> bool {
    false
}

/// Whether the sink's shell reads bash's `PIPESTATUS` array.
#[cfg(unix)]
fn shell_reads_pipestatus() -> bool {
    let Some(argv) = guard_command::restricted_pytest::workspace_shell_argv(
        "false | true; printf %s \"${PIPESTATUS[0]}\"",
    ) else {
        return false;
    };
    std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map(|run| run.status.success() && run.stdout == b"1")
        .unwrap_or(false)
}

/// Ways to report the status `$?` or a pipeline stage left.
const REPORTS: [&str; 6] = [
    "; rc=$?; echo \"rc=$rc\"",
    "; rc=$?; echo rc=$rc; exit $rc",
    "; status=$?\necho \"exit ${status}\"",
    "; rc=$?; printf 'rc=%s\\n' \"$rc\"",
    "; rc=$?; [ $rc -eq 0 ] && echo ok",
    " | tail -3; echo \"rc=${PIPESTATUS[0]}\"",
];

#[test]
fn a_read_that_reports_its_status_is_allowed() {
    let root = fixture("reads");
    let mut asked = Vec::new();
    for harness in ["codex", "omp", "claude-code"] {
        for read in ["cat src/one.ts", "grep -n x src/one.ts", "ls src"] {
            for report in REPORTS {
                // A stage's status is read only where the sink's shell has the array.
                if report.contains("PIPESTATUS") && !shell_reads_pipestatus() {
                    continue;
                }
                let command = format!("{read}{report}");
                let (action, reason) = decision(&root, harness, &command);
                if action != "allow" {
                    asked.push(format!("{harness}: {command}: {action} {reason}"));
                }
            }
        }
    }
    assert!(asked.is_empty(), "{}", asked.join("\n"));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_build_that_reports_its_status_runs_in_the_sandbox() {
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    let root = fixture("builds");
    for command in [
        "make build > out.log 2>&1; rc=$?; tail -3 out.log; echo \"rc=$rc\"",
        "make build > out.log 2>&1; rc=$?; tail -3 out.log; echo \"rc=$rc\"; exit $rc",
        "make build; rc=$?; echo \"exit: ${rc}\"",
        "make build; rc=$?; printf 'rc=%d\\n' $rc",
        "make build; rc=$?; [ $rc -ne 0 ] && echo failed",
        "make build; echo \"rc=$?\"",
        "make build; rc=$?; printf 'rc=%u\\n' \"$rc\"; echo \"$rc\"",
        "make build; rc=$?; echo \"rc=$rc\"; exit $rc",
        "make build; rc=$?; printf 'rc=%u\\n' \"${rc}\"; echo \"$rc\"",
    ] {
        assert_eq!(
            decision(&root, "omp", command),
            (
                "sandbox-required".to_owned(),
                "native_workspace_containment_required".to_owned()
            ),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

/// On Linux the sink's shell is bash even where `/bin/sh` is dash.
#[test]
fn a_build_that_reports_its_first_stage_runs_in_the_sandbox() {
    if !guard_command::pretool::workspace_sandbox_available() {
        return;
    }
    if cfg!(target_os = "linux") {
        assert!(shell_reads_pipestatus());
    }
    if !shell_reads_pipestatus() {
        return;
    }
    let root = fixture("first-stage");
    for command in [
        "make build 2>&1 | tail -5; echo \"${PIPESTATUS[0]}\"",
        "./tool.sh | tail -5; echo \"${PIPESTATUS[0]}\"",
    ] {
        assert_eq!(
            decision(&root, "omp", command),
            (
                "sandbox-required".to_owned(),
                "native_workspace_containment_required".to_owned()
            ),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_status_set_again_or_tested_as_a_file_keeps_its_own_answer() {
    let root = fixture("reassigned");
    for command in [
        "make build; rc=$?; printf -v rc %b '\\057etc\\057passwd'; test -r \"$rc\"",
        "make build; rc=$?; printf -v rc %s ../notes.md; test -f \"$rc\"",
        "make build; rc=$?; test -r \"$rc\"",
        "make build; rc=$?; [ -e $rc ] && echo found",
        "make build; rc=$?; echo \"${rc:=../notes.md}\"; test -f \"$rc\"",
        "make build; rc=$?; echo $(rc=../notes.md); test -f \"$rc\"",
        "make build; rc=$?; echo \"${a[rc=0]}\"; test -f \"$rc\"",
    ] {
        assert_ne!(
            decision(&root, "omp", command),
            (
                "sandbox-required".to_owned(),
                "native_workspace_containment_required".to_owned()
            ),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_status_used_as_a_path_or_beside_a_private_read_is_not_allowed() {
    let root = fixture("refusals");
    for command in [
        "cat notes.md; rc=$?; cat ../$rc",
        "cat notes.md; rc=$?; cat logs/$rc",
        "cat notes.md; rc=$?; echo \"rc=$rc\"; cat ~/.ssh/id_ed25519",
        "cat ~/.ssh/id_ed25519; rc=$?; echo \"rc=$rc\"",
        "cat notes.md; rc=$?; echo \"rc=$rc\" > ~/.zshrc",
        "cat notes.md; rc=$?; echo x > ~/$rc",
        "cat notes.md; rc=$?; echo \"$(cat ~/.ssh/$rc)\"",
        "cat notes.md; rc=$?; echo \"$rc\" | xargs -I{} cat ~/.ssh/{}",
        "cat notes.md; rc=$?; rc=~/.ssh/id_ed25519; echo \"$rc\"; cat $rc",
        "cat notes.md; rc=$?; rc=$?; echo \"$rc\"",
        "cat notes.md; rc=$?; printf -v f '%s' ~/.ssh/id_ed25519; echo $rc; cat $f",
        "cat notes.md | tail -1; cat ~/.ssh/${PIPESTATUS[0]}",
        "rc=$?; echo \"rc=$rc\"; rm -rf ~/documents",
    ] {
        assert_ne!(decision(&root, "codex", command).0, "allow", "{command}");
    }
    let _ = std::fs::remove_dir_all(root);
}
