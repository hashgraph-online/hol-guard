//! A Cargo or Go test run narrowed by test name, package or target is
//! judged the same whether the name holds a credential word or not. The
//! name selects among tests the run builds; it opens no file, so it does not
//! mark the run as a sensitive read.
#![cfg(unix)]

use crate::pretool_contained_wrappers::{classify, fixture};

/// Each command, and the same command with every credential word swapped
/// for a neutral one.
const PAIRS: &[(&str, &str)] = &[
    (
        "cargo test -p guard-secure-fs secret_scan",
        "cargo test -p guard-secure-fs row_parse",
    ),
    (
        "cargo test -p guard-command --test integration redacts_api_key -- --exact",
        "cargo test -p guard-command --test integration redacts_row -- --exact",
    ),
    (
        "cargo test --test secret_scan_cases -- --nocapture",
        "cargo test --test row_parse_cases -- --nocapture",
    ),
    (
        "cargo test --workspace -- --skip password_prompt",
        "cargo test --workspace -- --skip row_prompt",
    ),
    (
        "cargo test -p secret-store 2>&1 | tail -20",
        "cargo test -p row-store 2>&1 | tail -20",
    ),
    (
        "cargo nextest run -p guard-command secret_scan",
        "cargo nextest run -p guard-command row_parse",
    ),
    (
        "go test ./... -run TestSecretScan",
        "go test ./... -run TestRowParse",
    ),
    (
        "go test -run 'TestPassword/rejects_empty' ./auth",
        "go test -run 'TestRows/rejects_empty' ./auth",
    ),
];

#[test]
fn a_credential_word_in_a_test_name_changes_nothing() {
    let root = fixture();
    for harness in ["claude-code", "codex", "omp", "zcode"] {
        for (command, neutral) in PAIRS {
            let result = classify(&root, harness, command);
            let twin = classify(&root, harness, neutral);
            assert!(!result.action.sensitive_target, "{harness}: {command}");
            assert_eq!(
                (result.minimum_action, result.reason_code),
                (twin.minimum_action, twin.reason_code),
                "{harness}: {command}"
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_test_run_word_that_can_reach_a_file_stays_sensitive() {
    let root = fixture();
    for harness in ["claude-code", "codex", "omp", "zcode"] {
        for command in [
            "cargo test --manifest-path secrets/Cargo.toml",
            "cargo test row_parse -- --logfile .env",
            "cargo test secrets/scan",
            "cargo test secret_scan | xargs cat",
            "cargo test secret_scan; cat .env",
            "cargo run secret_scan",
            "go test ./secrets/... -run TestScan",
            "go test -run TestScan ./... -args -token-file .env",
        ] {
            let result = classify(&root, harness, command);
            assert!(result.action.sensitive_target, "{harness}: {command}");
            assert_ne!(result.minimum_action, "allow", "{harness}: {command}");
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}
