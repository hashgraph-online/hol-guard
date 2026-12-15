use super::*;
use std::os::unix::fs::PermissionsExt;

const NOW: u64 = 1_900_000_000;
const CALL: &str = "make check";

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
    issue(&guard_home, "omp", &work, CALL, NOW).unwrap();
    assert!(take(&guard_home, "omp", &work, CALL, NOW + 5));
    assert!(!take(&guard_home, "omp", &work, CALL, NOW + 6));
}

#[test]
fn a_receipt_opens_no_other_call_harness_or_directory() {
    let (root, guard_home, work) = homes();
    let other = root.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    issue(&guard_home, "omp", &work, CALL, NOW).unwrap();
    assert!(!take(
        &guard_home,
        "omp",
        &work,
        "make check; make clean",
        NOW
    ));
    assert!(!take(&guard_home, "grok", &work, CALL, NOW));
    assert!(!take(&guard_home, "omp", &other, CALL, NOW));
    assert!(take(&guard_home, "omp", &work, CALL, NOW));
}

#[test]
fn a_receipt_names_the_directory_however_it_is_spelled() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", &work, CALL, NOW).unwrap();
    assert!(take(&guard_home, "omp", &work.join("."), CALL, NOW));
}

#[test]
fn an_expired_or_future_receipt_is_refused_and_used_up() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", &work, CALL, NOW).unwrap();
    assert!(!take(
        &guard_home,
        "omp",
        &work,
        CALL,
        NOW + LIFETIME_SECONDS + 1
    ));
    issue(&guard_home, "omp", &work, CALL, NOW + 60).unwrap();
    assert!(!take(&guard_home, "omp", &work, CALL, NOW));
    assert!(!take(&guard_home, "omp", &work, CALL, NOW + 60));
}

#[test]
fn a_store_others_can_reach_opens_nothing() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", &work, CALL, NOW).unwrap();
    let store = guard_home.join(DIRECTORY);
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(!take(&guard_home, "omp", &work, CALL, NOW));
    assert!(issue(&guard_home, "omp", &work, CALL, NOW).is_none());
}

#[test]
fn a_linked_store_opens_nothing() {
    let (root, guard_home, work) = homes();
    let elsewhere = root.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, guard_home.join(DIRECTORY)).unwrap();
    assert!(issue(&guard_home, "omp", &work, CALL, NOW).is_none());
    assert!(!take(&guard_home, "omp", &work, CALL, NOW));
}

#[test]
fn a_receipt_keeps_no_call_text() {
    let (_root, guard_home, work) = homes();
    issue(&guard_home, "omp", &work, CALL, NOW).unwrap();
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
    issue(&guard_home, "omp", &work, "first", NOW).unwrap();
    issue(&guard_home, "omp", &work, CALL, NOW + LIFETIME_SECONDS + 10).unwrap();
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
    assert!(!take(&guard_home, "pi", &work, CALL, NOW));
    assert!(take(&guard_home, "omp", &work, CALL, NOW + 1));
}
