#![cfg(unix)]

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

#[test]
fn native_cli_initializes_and_joins_private_codex_capture() {
    let runtime = [
        "NEXTEST_BIN_EXE_hol-guard-runtime",
        "NEXTEST_BIN_EXE_hol_guard_runtime",
    ]
    .into_iter()
    .find_map(std::env::var_os)
    .unwrap_or_else(|| env!("CARGO_BIN_EXE_hol-guard-runtime").into());
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path().canonicalize().unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    let expires_at = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300)
        .to_string();
    let mut init = Command::new(&runtime);
    init.env_clear()
        .args(["codex-binding-capture", "init"])
        .arg(&home)
        .args(["run-1", &expires_at, "1", "4096"]);

    let created = init.output().unwrap();
    assert!(created.status.success(), "{:?}", created.stderr);
    let metadata: Value = serde_json::from_slice(&created.stdout).unwrap();
    let fields = metadata["session"].as_object().unwrap();
    assert_eq!(fields.len(), 5);
    assert_eq!(fields["run_id"], "run-1");
    assert_eq!(fields["max_records"], 1);
    assert_eq!(fields["max_bytes"], 4096);

    let refused = init.output().unwrap();
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());

    let input = home.join("records.jsonl");
    fs::write(&input, b"null\nnull\n").unwrap();
    let joined = Command::new(runtime)
        .env_clear()
        .args(["codex-binding-capture", "join"])
        .arg(&home)
        .arg("--stdin")
        .stdin(File::open(input).unwrap())
        .output()
        .unwrap();
    assert!(joined.status.success(), "{:?}", joined.stderr);
    let verdict: Value = serde_json::from_slice(&joined.stdout).unwrap();
    assert_eq!(
        verdict["result"]["issues"][0]["reason"],
        "record_not_object"
    );
    assert_eq!(
        verdict["result"]["issues"][1]["reason"],
        "record_limit_exceeded"
    );
}
