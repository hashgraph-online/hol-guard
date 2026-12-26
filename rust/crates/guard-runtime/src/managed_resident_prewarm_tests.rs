use super::*;

use std::fs;
use std::path::PathBuf;

fn test_directory(label: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "hol-guard-managed-prewarm-{label}-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    fs::create_dir(&directory).expect("test directory should be creatable");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .expect("test directory should be private");
    directory
}

#[test]
fn the_prewarm_asks_the_resident_for_its_health() {
    let value = crate::strict_json_value(PREWARM_PAYLOAD).expect("the payload should be a request");
    let operation =
        crate::strict_json::from_value::<crate::resident_protocol::ResidentOperationV1>(value)
            .expect("the resident should answer the operation the prewarm sends");
    assert!(
        matches!(
            operation,
            crate::resident_protocol::ResidentOperationV1::Health(_)
        ),
        "the prewarm asks for health, which decides nothing: {operation:?}"
    );
}

#[test]
fn the_prewarm_asks_the_resident_to_warm_cigar_for_its_guard_home() {
    let guard_home = test_directory("warm");
    let payload = warm_payload(&guard_home.join("native-runtime"), None)
        .expect("an absolute Guard home has a warm request");
    let value = crate::strict_json_value(&payload).expect("the payload should be a request");
    assert_eq!(value["request"]["query"]["kind"], "warm");
    assert_eq!(
        value["request"]["query"]["guard_home"],
        guard_home.to_str().expect("the test home is UTF-8")
    );
    let operation =
        crate::strict_json::from_value::<crate::resident_protocol::ResidentOperationV1>(value)
            .expect("the resident should accept the warm request");
    assert!(
        matches!(
            operation,
            crate::resident_protocol::ResidentOperationV1::ContextAssistance(_)
        ),
        "the warm goes to the CIGAR control surface: {operation:?}"
    );
    let restarted = warm_payload(
        &guard_home.join("native-runtime"),
        Some(("restarted_session", "5f0c-11")),
    )
    .expect("a restarted session rides on the warm");
    let restarted = crate::strict_json_value(&restarted).expect("the payload should be a request");
    assert_eq!(
        restarted["request"]["query"]["input"],
        serde_json::json!({"restarted_session": "5f0c-11"})
    );
    assert!(
        warm_payload(Path::new("native-runtime"), None).is_none(),
        "a relative state base names no Guard home the resident could match"
    );
    let _ = fs::remove_dir_all(&guard_home);
}

#[test]
fn the_warm_is_asked_again_only_while_the_resident_waits_for_its_binding() {
    let answer = |warm: &str| {
        Ok(serde_json::to_vec(&json!({"status": "ok", "payload": {"warm": warm}})).unwrap())
    };
    let mut answers = vec![answer("sent"), answer("waiting"), answer("waiting")];
    let mut asked = 0;
    warm_until_answered(
        Duration::from_secs(5),
        Duration::from_millis(1),
        b"{}",
        |_| {
            asked += 1;
            answers.pop().unwrap()
        },
    );
    assert_eq!(
        asked, 3,
        "a resident that got its binding is not asked again"
    );

    for first in [
        answer("skipped"),
        Err("native_resident_not_serving".to_owned()),
    ] {
        let mut first = Some(first);
        let mut asked = 0;
        warm_until_answered(
            Duration::from_secs(5),
            Duration::from_millis(1),
            b"{}",
            |_| {
                asked += 1;
                first.take().unwrap()
            },
        );
        assert_eq!(asked, 1, "only a missing binding is worth waiting for");
    }

    let started = Instant::now();
    warm_until_answered(
        Duration::from_millis(50),
        Duration::from_millis(5),
        b"{}",
        |_| answer("waiting"),
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a binding that never arrives ends the wait at the window"
    );
}

#[test]
fn a_client_already_holding_a_lease_keeps_the_prewarm_out() {
    let state_base = test_directory("held");
    let held = super::super::lease::acquire(&state_base).expect("the test should hold a lease");
    let started = Instant::now();
    run_with_hold(&state_base, Duration::from_secs(600), None)
        .expect("a held resident is a warm one");
    assert!(
        started.elapsed() < PREWARM_HOLD,
        "the prewarm returned before taking a lease or a hold of its own"
    );
    drop(held);
    let _ = fs::remove_dir_all(&state_base);
}

#[test]
fn the_hold_ends_when_its_window_closes() {
    let window = Duration::from_millis(120);
    let executable = std::env::current_exe().expect("the test binary should be on disk");
    let started = Instant::now();
    hold_lease(window, Some(&executable));
    assert!(
        started.elapsed() >= window,
        "the hold served its whole window"
    );
}

#[test]
fn the_hold_ends_when_this_runtime_is_uninstalled() {
    let state_base = test_directory("uninstalled");
    let missing = state_base.join("hol-guard-runtime");
    let started = Instant::now();
    hold_lease(Duration::from_secs(600), Some(&missing));
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "an uninstalled runtime ends the hold instead of keeping the replaced resident alive"
    );
    let _ = fs::remove_dir_all(&state_base);
}

#[test]
fn the_hold_ends_when_a_new_runtime_is_installed_over_this_one() {
    // An upgrade installs atomically: the path it replaces never disappears,
    // so a hold that watched only for absence would keep the replaced
    // resident leased while the new runtime tried to retire it.
    let state_base = test_directory("upgraded");
    let installed = state_base.join("hol-guard-runtime");
    fs::write(&installed, b"the runtime this prewarm started").expect("the runtime should install");
    let replacement = state_base.join("hol-guard-runtime.new");
    fs::write(&replacement, b"the runtime an upgrade installs").expect("the upgrade should stage");

    let watched = installed.clone();
    let upgrade = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        fs::rename(&replacement, &watched).expect("the upgrade should replace the runtime");
    });

    let started = Instant::now();
    hold_lease(Duration::from_secs(600), Some(&installed));
    let held = started.elapsed();
    upgrade.join().expect("the upgrade thread should finish");

    assert!(
        held < Duration::from_secs(30),
        "a runtime replaced at the same path ends the hold, after {held:?}"
    );
    let _ = fs::remove_dir_all(&state_base);
}

#[test]
fn a_nearly_spent_restart_budget_keeps_the_prewarm_out() {
    // A prewarm is an optimisation; the spawn a user is waiting on is not.
    // With one free restart left, the prewarm must leave it alone.
    let state_base = test_directory("budget");
    let digest = runtime_digest().expect("the test runtime should have a digest");
    let scope = state_scope(&state_base, &digest).expect("the scope should be creatable");

    assert!(
        super::super::restart_budget::speculative_spawn_allowed(&scope)
            .expect("an unused budget should be readable"),
        "a host that has restarted nothing may be prewarmed"
    );

    super::super::restart_budget::consume(&scope).expect("the first spawn should be charged");
    assert!(
        super::super::restart_budget::speculative_spawn_allowed(&scope)
            .expect("the budget should be readable"),
        "one charged restart still leaves room for a prewarm and a real request"
    );

    super::super::restart_budget::consume(&scope).expect("the second spawn should be charged");
    assert!(
        !super::super::restart_budget::speculative_spawn_allowed(&scope)
            .expect("the budget should be readable"),
        "the last free restart belongs to a request someone is waiting on"
    );

    let started = Instant::now();
    run_with_hold(&state_base, Duration::from_secs(600), None)
        .expect("a prewarm that stands down is not a failure");
    assert!(
        started.elapsed() < PREWARM_HOLD,
        "the prewarm returned without taking a lease or a hold"
    );
    let _ = fs::remove_dir_all(&state_base);
}

#[test]
fn an_unknown_executable_still_serves_the_window() {
    let window = Duration::from_millis(120);
    let started = Instant::now();
    hold_lease(window, None);
    assert!(
        started.elapsed() >= window,
        "an unknown executable bounds nothing but the upgrade watch"
    );
}

#[test]
fn only_the_first_warm_says_that_a_session_has_just_started() {
    let home = std::env::temp_dir().join("guard-home");
    let sent = |key: &str| {
        let payload = warm_payload(&home.join("native-runtime"), Some((key, "5f0c-11"))).unwrap();
        let mut sent = Vec::new();
        warm_until_answered(
            Duration::from_secs(5),
            Duration::from_millis(1),
            &payload,
            |payload| {
                let frame: serde_json::Value = serde_json::from_slice(payload).unwrap();
                sent.push(frame["request"]["query"]["input"].clone());
                let warm = if sent.len() < 3 { "waiting" } else { "sent" };
                Ok(serde_json::to_vec(&json!({"payload": {"warm": warm}})).unwrap())
            },
        );
        sent
    };
    assert_eq!(
        sent("started_session"),
        [json!({"started_session": "5f0c-11"}), json!({}), json!({})]
    );
    let restarted = json!({"restarted_session": "5f0c-11"});
    assert_eq!(sent("restarted_session"), vec![restarted; 3]);
}
