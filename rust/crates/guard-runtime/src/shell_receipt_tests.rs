use super::*;
use std::os::unix::fs::PermissionsExt;

const NOW: u64 = 1_900_000_000;
const CALL: &str = "make check";
const SESSION: &str = "session-1";

fn homes() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let guard_home = root.path().join("guard");
    let work = root.path().join("work");
    std::fs::create_dir_all(&guard_home).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    (root, guard_home, work)
}

#[test]
fn a_receipt_runs_its_own_call_once() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", SESSION, &work, CALL, NOW).unwrap();
    assert!(take(&guard_home, "omp", SESSION, &work, CALL, NOW + 5));
    assert!(!take(&guard_home, "omp", SESSION, &work, CALL, NOW + 6));
}

#[test]
fn a_receipt_opens_no_other_call_harness_or_directory() {
    let (root, guard_home, work) = homes();
    let other = root.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    issue(&guard_home, "omp", SESSION, &work, CALL, NOW).unwrap();
    assert!(!take(
        &guard_home,
        "omp",
        SESSION,
        &work,
        "make check; make clean",
        NOW
    ));
    assert!(!take(&guard_home, "grok", SESSION, &work, CALL, NOW));
    assert!(!take(&guard_home, "omp", SESSION, &other, CALL, NOW));
    assert!(take(&guard_home, "omp", SESSION, &work, CALL, NOW));
}

#[test]
fn a_receipt_names_the_directory_however_it_is_spelled() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", SESSION, &work, CALL, NOW).unwrap();
    assert!(take(
        &guard_home,
        "omp",
        SESSION,
        &work.join("."),
        CALL,
        NOW
    ));
}

#[test]
fn an_expired_or_future_receipt_is_refused_and_used_up() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", SESSION, &work, CALL, NOW).unwrap();
    assert!(!take(
        &guard_home,
        "omp",
        SESSION,
        &work,
        CALL,
        NOW + LIFETIME_SECONDS + 1
    ));
    issue(&guard_home, "omp", SESSION, &work, CALL, NOW + 60).unwrap();
    assert!(!take(&guard_home, "omp", SESSION, &work, CALL, NOW));
    assert!(!take(&guard_home, "omp", SESSION, &work, CALL, NOW + 60));
}

#[test]
fn a_store_others_can_reach_opens_nothing() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", SESSION, &work, CALL, NOW).unwrap();
    let store = guard_home.join(DIRECTORY);
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(!take(&guard_home, "omp", SESSION, &work, CALL, NOW));
    assert!(issue(&guard_home, "omp", SESSION, &work, CALL, NOW).is_none());
}

#[test]
fn a_linked_store_opens_nothing() {
    let (root, guard_home, work) = homes();
    let elsewhere = root.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, guard_home.join(DIRECTORY)).unwrap();
    assert!(issue(&guard_home, "omp", SESSION, &work, CALL, NOW).is_none());
    assert!(!take(&guard_home, "omp", SESSION, &work, CALL, NOW));
}

#[test]
fn a_receipt_keeps_no_call_text() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", SESSION, &work, CALL, NOW).unwrap();
    let store = guard_home.join(DIRECTORY);
    let entries: Vec<_> = std::fs::read_dir(&store).unwrap().flatten().collect();
    assert_eq!(entries.len(), 1);
    let name = entries[0].file_name().into_string().unwrap();
    assert_eq!(name.len(), 64);
    assert_eq!(
        std::fs::read_to_string(entries[0].path()).unwrap(),
        NOW.to_string()
    );
    let mode = entries[0].metadata().unwrap().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn issuing_clears_receipts_that_can_no_longer_be_used() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", SESSION, &work, "first", NOW).unwrap();
    issue(
        &guard_home,
        "omp",
        SESSION,
        &work,
        CALL,
        NOW + LIFETIME_SECONDS + 10,
    )
    .unwrap();
    let left = std::fs::read_dir(guard_home.join(DIRECTORY))
        .unwrap()
        .count();
    assert_eq!(left, 1);
}

fn shell_call(work: &Path) -> serde_json::Map<String, serde_json::Value> {
    serde_json::json!({
        "tool_name": "bash",
        "tool_input": {"command": CALL},
        "cwd": work.to_str().unwrap(),
        "session_id": SESSION,
    })
    .as_object()
    .unwrap()
    .clone()
}

#[test]
fn only_a_plain_allow_names_a_host_call() {
    let (_root, _guard_home, work) = homes();
    let payload = shell_call(&work);
    for decision in ["review", "deny", "block", "sandbox-required"] {
        let result = serde_json::json!({"decision": decision});
        assert!(
            allowed_call(&payload, Some(&result)).is_none(),
            "{decision}"
        );
    }
    assert!(allowed_call(&payload, None).is_none());
    let allow = serde_json::json!({"decision": "allow"});
    assert!(allowed_call(&payload, Some(&allow)).is_some());
}

#[test]
fn an_allow_leaves_a_receipt_only_where_the_shim_is_installed() {
    let (_root, guard_home, work) = homes();
    let allow = serde_json::json!({"decision": "allow"});
    let call = allowed_call(&shell_call(&work), Some(&allow)).unwrap();
    assert!(issue_for_shim(&guard_home, "omp", &call, NOW).is_none());
    assert!(!guard_home.join(DIRECTORY).exists());
    std::fs::create_dir_all(guard_home.join("shell/omp")).unwrap();
    for harness in ["", "..", "omp/../omp"] {
        assert!(issue_for_shim(&guard_home, harness, &call, NOW).is_none());
    }
    issue_for_shim(&guard_home, "omp", &call, NOW).unwrap();
    assert!(!take(&guard_home, "pi", SESSION, &work, CALL, NOW));
    assert!(take(&guard_home, "omp", SESSION, &work, CALL, NOW + 1));
}

#[test]
fn a_command_field_on_another_tool_names_no_host_call() {
    let (_root, _guard_home, work) = homes();
    let allow = serde_json::json!({"decision": "allow"});
    for tool in ["Read", "Write", "view", "mcp__shell__run"] {
        let mut payload = shell_call(&work);
        payload.insert("tool_name".to_owned(), serde_json::json!(tool));
        assert!(allowed_call(&payload, Some(&allow)).is_none(), "{tool}");
        assert!(approved_call(&payload).is_none(), "{tool}");
    }
    let mut payload = shell_call(&work);
    payload.remove("tool_name");
    assert!(approved_call(&payload).is_none());
    for tool in ["Bash", "shell", "zsh"] {
        payload.insert("tool_name".to_owned(), serde_json::json!(tool));
        assert!(approved_call(&payload).is_some(), "{tool}");
    }
}

#[test]
fn a_staged_receipt_is_published_only_when_its_write_commits() {
    let (_root, guard_home, work) = homes();
    std::fs::create_dir_all(guard_home.join("shell/omp")).unwrap();
    let call = || approved_call(&shell_call(&work)).unwrap();
    stage_for_shim(&guard_home, "omp", call(), NOW);
    settle(false);
    assert!(
        !take(&guard_home, "omp", SESSION, &work, CALL, NOW + 1),
        "rolled back"
    );
    stage_for_shim(&guard_home, "omp", call(), NOW);
    let mark = staged_mark();
    stage_for_shim(&guard_home, "pi", call(), NOW);
    discard_since(mark);
    settle(true);
    assert!(
        take(&guard_home, "omp", SESSION, &work, CALL, NOW + 1),
        "committed"
    );
    assert!(
        !take(&guard_home, "pi", SESSION, &work, CALL, NOW + 1),
        "savepoint"
    );
    assert_eq!(staged_mark(), 0);
}

#[test]
fn a_receipt_being_written_is_not_pruned() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", SESSION, &work, "first", NOW).unwrap();
    let staging = guard_home.join(DIRECTORY).join(".in-flight");
    std::fs::write(&staging, b"").unwrap();
    let written = std::fs::metadata(&staging).unwrap().mtime();
    let now = u64::try_from(written).unwrap();
    issue(&guard_home, "omp", SESSION, &work, CALL, now).unwrap();
    assert!(staging.exists(), "a fresh staging name is left alone");
    issue(
        &guard_home,
        "omp",
        SESSION,
        &work,
        "later",
        now + LIFETIME_SECONDS + 1,
    )
    .unwrap();
    assert!(!staging.exists(), "a stale one is removed");
    let names: Vec<_> = std::fs::read_dir(guard_home.join(DIRECTORY))
        .unwrap()
        .flatten()
        .filter(|entry| entry.file_name().as_encoded_bytes().starts_with(b"."))
        .collect();
    assert!(names.is_empty(), "issue leaves no staging name behind");
}

#[test]
fn a_receipt_opens_nothing_in_another_session_and_needs_one() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", SESSION, &work, CALL, NOW).unwrap();
    assert!(!take(&guard_home, "omp", "session-2", &work, CALL, NOW));
    assert!(!take(&guard_home, "omp", "", &work, CALL, NOW));
    assert!(take(&guard_home, "omp", SESSION, &work, CALL, NOW));
    assert!(issue(&guard_home, "omp", "", &work, CALL, NOW).is_none());
    let mut sessionless = shell_call(&work);
    sessionless.remove("session_id");
    let allow = serde_json::json!({"decision": "allow"});
    assert!(allowed_call(&sessionless, Some(&allow)).is_none());
}
