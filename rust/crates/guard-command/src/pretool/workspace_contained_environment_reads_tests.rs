//! A program that passes its environment on runs inside the sandbox, inline
//! or fed on standard input;
//! one that also names a credential keeps its review.
use super::only_environment_reads;
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};

fn outcome(harness: &str, command: &str, cwd: &std::path::Path) -> (String, String) {
    let controls = controls();
    let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        Some("/Users/nobody"),
        cwd.to_str(),
    );
    (result.reason_code, result.minimum_action)
}

const PASSES_ENVIRONMENT: &[&str] = &[
    "python3 -c 'import os, subprocess, sys; subprocess.run([sys.executable, \"-c\", \"print(1)\"], env={**os.environ, \"PYTHONHASHSEED\": \"0\"})'",
    "python3 -c 'import os, subprocess, sys; subprocess.run([sys.executable, \"-c\", \"print(1)\"], env=dict(os.environ, PYTHONHASHSEED=\"0\"))'",
    "python3 -c 'import os; print(os.environ.get(\"HOME\"))'",
    "node -e 'console.log(process.env.NODE_ENV)'",
];

/// The same programs fed on standard input, which reach the sandbox through
/// the input-redirect route rather than the inline one.
const FED_ON_STDIN: &[&str] = &[
    "python3 << 'EOF'\nimport os, subprocess, sys\nsubprocess.run([sys.executable, '-c', 'print(1)'], env={**os.environ, 'PYTHONHASHSEED': '0'})\nEOF",
    "python3 << 'EOF'\nimport os\nprint(os.environ.get('HOME'))\nEOF",
];

const NAMES_A_CREDENTIAL: &[&str] = &[
    "python3 << 'EOF'\nimport os\nprint(os.environ['AWS_SECRET_ACCESS_KEY'])\nEOF",
    "python3 -c 'import os; print(os.environ[\"API_KEY\"])'",
    "python3 << 'EOF'\nimport os\nprint(os.environ, open(os.path.expanduser('~/.ssh/id_rsa')).read())\nEOF",
    "node -e 'console.log(process.env.GITHUB_PASSWORD)'",
];

#[test]
fn only_the_environment_words_are_set_aside() {
    for command in PASSES_ENVIRONMENT.iter().chain(FED_ON_STDIN) {
        assert!(only_environment_reads(Some(command)), "{command}");
    }
    for command in NAMES_A_CREDENTIAL {
        assert!(!only_environment_reads(Some(command)), "{command}");
    }
    for command in ["cat .env", "printenv", "python3 -c 'print(1)'"] {
        assert!(!only_environment_reads(Some(command)), "{command}");
    }
    assert!(!only_environment_reads(None));
}

#[test]
fn a_program_passing_its_environment_on_runs_contained() {
    let ws = workspace("environment-reads", true);
    for command in PASSES_ENVIRONMENT {
        for harness in ["codex", "claude-code", "omp"] {
            let (reason, _) = outcome(harness, command, &ws);
            assert_eq!(reason == CONTAINED, host(), "{reason} {harness}: {command}");
        }
    }
    // Windows reads a fed program through its own planner, which this rule
    // does not change, so only the hosts the input route serves are pinned.
    if !host() {
        return;
    }
    for command in FED_ON_STDIN {
        for harness in ["codex", "claude-code", "omp"] {
            let (reason, _) = outcome(harness, command, &ws);
            assert_eq!(reason, CONTAINED, "{harness}: {command}");
        }
    }
}

#[test]
fn a_program_naming_a_credential_keeps_its_review() {
    let ws = workspace("environment-credentials", true);
    for command in NAMES_A_CREDENTIAL {
        for harness in ["codex", "claude-code", "omp"] {
            let (reason, minimum) = outcome(harness, command, &ws);
            assert_ne!(reason, CONTAINED, "{harness}: {command}");
            assert_ne!(minimum, "allow", "{harness}: {command} ({reason})");
        }
    }
}
