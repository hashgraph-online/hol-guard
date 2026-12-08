//! `lsof -ti:3000 | xargs kill -9` and `pgrep -f vite | xargs kill` free a
//! port or stop a dev server. The parser refused `xargs` as a nested command
//! executor, so the segment failed evaluation and became a block with nothing
//! to approve. When `xargs` runs only `kill` with a signal, the command now
//! meets the same review as `kill -9 $(lsof -ti:3000)`. Every other `xargs`
//! program keeps its earlier handling.
#![cfg(unix)]

use crate::git_helper_fixture::{evaluate_pre_tool_envelope_with_context, FixtureCleanup};
use serde_json::json;
use std::path::PathBuf;

fn evaluate(label: &str, harness: &str, command: &str) -> guard_contracts::PreToolResultV1 {
    let root =
        PathBuf::from("/tmp").join(format!("guard-xargs-kill-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let _cleanup = FixtureCleanup(root.clone());
    let home = root.join("home");
    let cwd = home.join("Code/org/web-app");
    std::fs::create_dir_all(&cwd).unwrap();
    evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        None,
        None,
        home.to_str(),
        cwd.to_str(),
    )
}

const HARNESSES: [&str; 4] = ["claude-code", "codex", "omp", "zcode"];

#[test]
fn signalling_listed_processes_through_xargs_is_reviewed_not_blocked() {
    for harness in HARNESSES {
        for command in [
            "lsof -ti:3000 | xargs kill",
            "lsof -ti:3000 | xargs kill -9",
            "lsof -ti :5173 | xargs kill -9 2>/dev/null || true",
            "lsof -ti:3000 | xargs kill 2>/dev/null; echo done",
            "pgrep -f vite | xargs kill",
            "pgrep -f 'next dev' | xargs -r kill -TERM",
            "lsof -ti:8080 | xargs -n1 kill -9",
            "lsof -t -i tcp:4000 | xargs -I{} kill -9 {}",
            "pgrep node | xargs kill -s TERM",
            "cat server.pid | xargs kill",
        ] {
            let result = evaluate("review", harness, command);
            assert_eq!(result.minimum_action, "review", "{harness}: {command}");
            assert_ne!(
                result.reason_code, "native_command_extension_evaluation_failed",
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn other_programs_run_by_xargs_keep_their_handling() {
    for harness in HARNESSES {
        for command in [
            "find . -name '*.tmp' | xargs rm -rf",
            "lsof -ti:3000 | xargs sh -c 'kill -9 $0'",
            "pgrep node | xargs kill -9 1",
            "pgrep node | xargs -a pids.txt kill",
            "pgrep node | xargs sudo kill",
            "pgrep node | xargs pkill",
        ] {
            let result = evaluate("other", harness, command);
            assert_ne!(result.minimum_action, "allow", "{harness}: {command}");
        }
    }
}
