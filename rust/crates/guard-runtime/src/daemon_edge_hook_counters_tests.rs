use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::{capacity_harness, note_resident_at, resident_counts, slot, Counts, ResidentLog};
use serde_json::{json, Value};

#[test]
fn an_unknown_harness_counts_as_other() {
    assert_eq!(slot("claude-code"), "claude-code");
    assert_eq!(slot("Claude-Code"), "other");
    assert_eq!(slot("gemini"), "other");
}

#[test]
fn miss_reasons_count_per_harness_and_unknown_reasons_collapse() {
    let mut counts = Counts::default();
    counts.note("codex", Some("no_resident"));
    counts.note("codex", Some("no_resident"));
    counts.note("codex", Some("/etc/passwd"));
    counts.note("muse", None);
    assert_eq!(
        counts.detail(),
        r#"{"missed":{"codex":{"no_resident":2,"unknown":1}},"received":{"codex":3,"muse":1}}"#
    );
}

#[test]
fn capacity_counts_under_the_adapter_an_alias_names() {
    assert_eq!(capacity_harness("claude"), "claude-code");
    assert_eq!(capacity_harness("oh-my-pi"), "omp");
    assert_eq!(capacity_harness("zai-zcode"), "zcode");
    assert_eq!(capacity_harness("paseo"), "paseo");
    assert_eq!(capacity_harness("qodercli"), "qoder");
    assert_eq!(capacity_harness("claude_code"), "other");
    assert_eq!(capacity_harness(""), "other");
}

#[test]
fn resident_counter_pages_are_bounded_and_normalized() {
    let normalized = resident_counts(&json!({
        "by_harness": {
            "codex": {"answer": 3},
            "gemini": {"answer": 1}
        }
    }))
    .expect("valid counters");
    assert_eq!(
        normalized,
        json!({"codex": {"answer": 3}, "other": {"answer": 1}})
    );
}

#[test]
fn malformed_resident_counter_pages_are_ignored() {
    assert!(resident_counts(&json!({"by_harness": []})).is_none());
    assert!(resident_counts(&json!({
        "by_harness": {"codex": {"Bad-Code": 1}}
    }))
    .is_none());
    assert!(resident_counts(&json!({
        "by_harness": {"codex": {"answer": -1}}
    }))
    .is_none());
}

fn direct_log_details(home: &Path) -> Vec<Value> {
    std::fs::read_to_string(home.join("logs/daemon.log"))
        .unwrap()
        .lines()
        .map(|line| {
            let record: Value = serde_json::from_str(line).unwrap();
            assert_eq!(record["event"], "hook_direct_counters");
            serde_json::from_str(record["detail"].as_str().unwrap()).unwrap()
        })
        .collect()
}

#[test]
fn resident_logs_changed_counts_and_epochs_at_most_once_per_interval() {
    let home = tempfile::tempdir().unwrap();
    let log = Mutex::new(ResidentLog::default());
    let start = Instant::now();
    let note = |seconds, epoch, count| {
        note_resident_at(
            &log,
            home.path(),
            epoch,
            &json!({"by_harness": {"codex": {"answer": count}}}),
            start + Duration::from_secs(seconds),
        );
    };
    note_resident_at(
        &log,
        home.path(),
        "epoch-a",
        &json!({"by_harness": {}}),
        start,
    );
    note(0, "", 3);
    assert!(!home.path().join("logs/daemon.log").exists());

    note(0, "epoch-a", 3);
    note(299, "epoch-a", 4);
    assert_eq!(direct_log_details(home.path()).len(), 1);
    note(300, "epoch-a", 4);
    note(600, "epoch-a", 4);
    assert_eq!(direct_log_details(home.path()).len(), 2);
    note(600, "epoch-b", 4);
    assert_eq!(
        direct_log_details(home.path()),
        vec![
            json!({"epoch": "epoch-a", "resident": {"codex": {"answer": 3}}}),
            json!({"epoch": "epoch-a", "resident": {"codex": {"answer": 4}}}),
            json!({"epoch": "epoch-b", "resident": {"codex": {"answer": 4}}}),
        ]
    );
}

#[test]
fn a_failed_resident_log_write_is_retried_after_the_interval() {
    let home = tempfile::tempdir().unwrap();
    let blocked = home.path().join("logs");
    std::fs::write(&blocked, b"blocked until the sink recovers").unwrap();
    let log = Mutex::new(ResidentLog::default());
    let start = Instant::now();
    let counters = json!({"by_harness": {"codex": {"answer": 3}}});
    let note = |seconds| {
        note_resident_at(
            &log,
            home.path(),
            "epoch-a",
            &counters,
            start + Duration::from_secs(seconds),
        );
    };

    note(0);
    std::fs::remove_file(&blocked).unwrap();
    note(299);
    assert!(!home.path().join("logs/daemon.log").exists());
    note(300);
    assert_eq!(
        direct_log_details(home.path()),
        vec![json!({"epoch": "epoch-a", "resident": {"codex": {"answer": 3}}})]
    );
}
