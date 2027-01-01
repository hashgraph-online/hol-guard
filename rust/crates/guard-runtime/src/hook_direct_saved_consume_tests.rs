#[cfg(unix)]
use super::super::tests::{binding, bound_query, local_store, vectors, workspace};
use super::*;
#[cfg(unix)]
use rusqlite::Connection;

/// `_native_review_launch_target` (`hook_native_review_approval.py`) on each
/// payload, recorded from the daemon.
#[test]
fn launch_targets_match_the_daemon() {
    let cases = json!([
        [{"tool_name": "Bash", "tool_input": {"command": "  ls -la "}}, "  ls -la "],
        [{"tool_name": "Bash", "arguments": {"cmd": "echo hi"}}, "echo hi"],
        [{"tool_name": "Read", "tool_input": {"file_path": "  src/a.py  ", "path": "   "}}, "src/a.py"],
        [{"tool_name": "Read", "toolInput": {"path": "/etc/hosts", "url": "https://example.test/x"}}, "https://example.test/x"],
        [{"tool_name": "WebFetch", "tool_input": {"url": "\thttps://example.test\n", "target": "t"}}, "https://example.test"],
        [{"tool_name": "Edit", "tool_input": {"file_path": 7, "target": " t "}}, "t"],
        [{"tool_name": " Glob ", "tool_input": {"pattern": "*.py"}}, "tool:Glob"],
        [{"toolName": "Grep", "tool_input": {"path": ""}}, "tool:Grep"],
        [{"tool": "   ", "tool_input": "not-a-map"}, "tool:tool"],
        [{"tool_name": "Bash", "command": "top level", "tool_input": {"path": "p"}}, "top level"],
    ]);
    for case in cases.as_array().unwrap() {
        let payload = case[0].as_object().unwrap();
        let expected = case[1].as_str().unwrap();
        assert!(
            matches!(launch_target(payload), Ok(target) if target == expected),
            "{expected}"
        );
    }
}

#[test]
fn a_separator_python_strips_defers() {
    let payload = json!({"tool_name": "Read", "tool_input": {"path": "\u{1c}a"}});
    assert!(matches!(
        launch_target(payload.as_object().unwrap()),
        Err(HookDirectDefer::SavedDecision)
    ));
}

#[test]
fn a_missing_storage_gate_defers() {
    let home = std::env::temp_dir().join(format!("hg-consume-gate-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let _ = std::fs::remove_file(home.join(STORAGE_GATE_FILE_NAME));
    assert!(matches!(
        storage_gate(&home),
        Err(HookDirectDefer::SavedDecision)
    ));
    std::fs::write(home.join(STORAGE_GATE_FILE_NAME), b"").unwrap();
    assert!(storage_gate(&home).is_ok());
}

/// An exclusive Windows hold that overlaps the gate's range, here
/// `msvcrt.locking` on the first byte, keeps the resident out until it is
/// released.
#[cfg(windows)]
#[test]
fn a_daemon_storage_hold_defers_on_windows() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    let home = std::env::temp_dir().join(format!("hg-consume-hold-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let gate = home.join(STORAGE_GATE_FILE_NAME);
    std::fs::write(&gate, b"0").unwrap();
    let script = "import msvcrt, sys\n\
        handle = open(sys.argv[1], 'a+b')\n\
        handle.seek(0)\n\
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBRLCK, 1)\n\
        print('held', flush=True)\n\
        sys.stdin.read()\n";
    let mut daemon = Command::new("python")
        .args(["-c", script])
        .arg(&gate)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(daemon.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "held");
    assert!(matches!(
        storage_gate(&home),
        Err(HookDirectDefer::SavedDecision)
    ));
    daemon.stdin.take().unwrap().write_all(b"").unwrap();
    assert!(daemon.wait().unwrap().success());
    assert!(storage_gate(&home).is_ok());
}

#[cfg(unix)]
#[test]
fn store_files_stay_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let home = std::env::temp_dir().join(format!("hg-consume-mode-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let wal = home.join(format!("{STORE_FILE_NAME}-wal"));
    std::fs::write(&wal, b"").unwrap();
    std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o644)).unwrap();
    repair_store_permissions(&home);
    let mode = std::fs::metadata(&wal).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

/// The bound `Read` vector needs a POSIX workspace, as the lane does.
#[cfg(unix)]
const CONSUME_VECTORS: &str =
    include_str!("../testdata/guard_store/native_review_consume_vectors.json");

/// The inbox tables the daemon spends an approve-once from, the storage gate
/// it creates, and a request resolved as "allow once" for the bound `Read`
/// vector just now.
#[cfg(unix)]
pub(crate) fn seed_approval(
    path: &std::path::Path,
    connection: &Connection,
    identity: &str,
    workspace: &str,
) {
    let vectors: Value = serde_json::from_str(CONSUME_VECTORS).unwrap();
    connection
        .execute_batch(
            "create table guard_review_outbox_events (stream_sequence integer primary key, \
             payload_hash text not null default '')",
        )
        .unwrap();
    for statement in vectors["schema_sql"].as_array().unwrap() {
        connection
            .execute_batch(statement.as_str().unwrap())
            .unwrap();
    }
    let mut row = vectors["scenarios"][0]["rows"][0].clone();
    let now = super::super::super::lifecycle::utc_now_isoformat().unwrap();
    for (key, value) in [
        ("artifact_hash", identity),
        ("artifact_id", "claude-code:native-pretool:Read"),
        ("artifact_name", "Read"),
        ("launch_target", "src/a.py"),
        ("workspace", workspace),
        ("created_at", now.as_str()),
        ("resolved_at", now.as_str()),
    ] {
        row[key] = json!(value);
    }
    crate::guard_store_cmd_vectors_tests::insert_rows(
        connection,
        "approval_requests",
        &json!([row]),
    );
    std::fs::write(path.parent().unwrap().join("storage-access.lock"), b"").unwrap();
}

#[cfg(unix)]
fn consume_with(
    tag: &str,
    seed: bool,
    block: bool,
    between: impl FnOnce(SpendLedger),
) -> (
    Result<Value, HookDirectDefer>,
    Result<Value, HookDirectDefer>,
) {
    let vectors = vectors();
    let workspace = workspace(tag);
    let full = binding();
    let (edge, payload, artifact_id, exact) = bound_query(&full, &workspace);
    assert_eq!(artifact_id, "claude-code:native-pretool:Read");
    let receipt: Value = serde_json::from_slice::<Value>(&edge).unwrap()["receipt"].clone();
    let identity =
        crate::native_exact_action_op::review_binding_for(&exact, Some(&receipt), None).unwrap();
    let (path, connection) = local_store(tag);
    if seed {
        seed_approval(&path, &connection, &identity, &workspace);
        if block {
            connection
                .execute(
                    "update approval_requests set resolution_action = 'block'",
                    [],
                )
                .unwrap();
        }
    }
    let guard_home = path.parent().unwrap().to_str().unwrap().to_owned();
    let context = Context {
        harness: "claude-code",
        payload: &payload,
        recorded_payload: &payload,
        workspace: &workspace,
        home_dir: vectors["home_dir"].as_str().unwrap(),
        guard_home: &guard_home,
        binding: &full,
        hint: None,
    };
    let ledger = SpendLedger::begin();
    let first = super::super::answer(&edge, &context);
    between(ledger);
    let second = super::super::answer(&edge, &context);
    drop(SpendLedger::begin());
    (first, second)
}

/// The answer the hook receives spends the approval.
#[cfg(unix)]
fn final_answer(_ledger: SpendLedger) {
    assert!(
        commit(None),
        "the final answer could not spend its approval"
    );
}

/// A spend that reaches the store after the bridge's answer-by time leaves the
/// approval for the daemon's retry instead of spending it on a lost answer.
#[cfg(unix)]
#[test]
fn a_spend_past_the_answer_by_time_leaves_the_approval() {
    let (first, second) = consume_with("consume-late", true, false, |_ledger| {
        assert!(!commit(Some(std::time::Instant::now())));
    });
    assert!(first.is_ok());
    assert!(second.is_ok());
}

/// A final answer whose evidence has no room defers with its approval
/// unspent; once there is room it spends the approval and queues the record.
#[cfg(unix)]
#[test]
fn a_full_evidence_queue_leaves_the_approval_unspent() {
    let (first, second) = consume_with("consume-full", true, false, |_ledger| {
        let queue = crate::hook_direct_evidence::DirectEvidenceQueue::default();
        let held: Vec<_> = std::iter::from_fn(|| queue.reserve()).collect();
        assert!(!held.is_empty());
        let guard_home = PENDING
            .with(|pending| pending.borrow().clone())
            .unwrap()
            .guard_home;
        let home = Path::new(&guard_home);
        let record = || json!({"event": "PreToolUse"});
        let full = spend_and_offer(&queue, home, record(), false, None);
        assert!(matches!(full, Err(HookDirectDefer::EvidenceFull)));
        assert!(PENDING.with(|pending| pending.borrow().is_some()));
        drop(held);
        assert!(spend_and_offer(&queue, home, record(), false, None).is_ok());
        assert!(PENDING.with(|pending| pending.borrow().is_none()));
    });
    assert!(first.is_ok());
    assert!(matches!(second, Err(HookDirectDefer::ReviewQueue)));
}

/// A record larger than any the queue takes defers before the spend, so the
/// approval stays for the daemon's retry.
#[cfg(unix)]
#[test]
fn an_oversized_record_leaves_the_approval_unspent() {
    let (first, second) = consume_with("consume-oversized", true, false, |_ledger| {
        let queue = crate::hook_direct_evidence::DirectEvidenceQueue::default();
        let guard_home = PENDING
            .with(|pending| pending.borrow().clone())
            .unwrap()
            .guard_home;
        let padding = "x".repeat(crate::hook_direct_evidence::MAX_RECORD_BYTES);
        let record = json!({"event": "PreToolUse", "padding": padding});
        let oversized = spend_and_offer(&queue, Path::new(&guard_home), record, false, None);
        assert!(matches!(oversized, Err(HookDirectDefer::EvidenceFull)));
        assert!(PENDING.with(|pending| pending.borrow().is_some()));
    });
    assert!(first.is_ok());
    assert!(second.is_ok());
}

/// What an answer may do only once its approval is spent runs after the spend
/// that answer made, and never after one the daemon won.
#[cfg(unix)]
#[test]
fn a_staged_step_runs_only_after_this_answer_spends() {
    use std::{cell::Cell, rc::Rc};
    let ran = Rc::new(Cell::new(false));
    let staged = Rc::clone(&ran);
    let (first, _) = consume_with("consume-staged", true, false, move |_ledger| {
        let flag = Rc::clone(&staged);
        after_spend(move || flag.set(true));
        assert!(!staged.get(), "the step ran before the spend");
        assert!(commit(None));
        assert!(staged.get(), "the step did not run after the spend");
    });
    assert!(first.is_ok());
    assert!(ran.get());

    let ran = Rc::new(Cell::new(false));
    let staged = Rc::clone(&ran);
    let (first, _) = consume_with("consume-staged-raced", true, false, move |ledger| {
        let flag = Rc::clone(&staged);
        after_spend(move || flag.set(true));
        let mut daemon = PENDING.with(|pending| pending.borrow().clone()).unwrap();
        daemon.request_id = "daemon-settle".to_owned();
        assert!(crate::guard_store_op::evaluate(&daemon).is_ok());
        assert!(!commit(None));
        drop(ledger);
    });
    assert!(first.is_ok());
    assert!(!ran.get(), "a daemon-answered call was handed over");
}

/// A staged write may wait out its busy timeout after the spend. With less
/// time left than that, the spend is refused and the step dropped, so the
/// approval stays for the daemon instead of being spent on an answer the
/// bridge stops waiting for.
#[cfg(unix)]
#[test]
fn a_spend_leaves_room_for_its_staged_writes() {
    use std::time::{Duration, Instant};
    let answer_by = Instant::now() + Duration::from_secs(5);
    assert_eq!(spend_deadline(Some(answer_by), 0), Some(answer_by));
    assert_eq!(
        spend_deadline(Some(answer_by), 2),
        Some(answer_by - STAGED_STEP_RESERVE * 2)
    );
    assert_eq!(spend_deadline(None, 3), None);

    use std::{cell::Cell, rc::Rc};
    let ran = Rc::new(Cell::new(false));
    let staged = Rc::clone(&ran);
    let (first, second) = consume_with("consume-staged-late", true, false, move |_ledger| {
        let flag = Rc::clone(&staged);
        after_spend(move || flag.set(true));
        let close = Instant::now() + STAGED_STEP_RESERVE / 2;
        assert!(!commit(Some(close)), "spent with no room for its write");
    });
    assert!(!ran.get(), "a refused spend ran its staged write");
    assert!(first.is_ok());
    assert!(second.is_ok(), "the refused spend lost the approval");
}

/// Building an answer only looks at the approval: one that then defers to the
/// daemon leaves it unspent, so the retry the daemon settles is still allowed
/// instead of being asked about again.
#[cfg(unix)]
#[test]
fn a_deferred_answer_leaves_its_approve_once() {
    let (first, second) = consume_with("consume-deferred", true, false, drop);
    for answer in [first, second] {
        let answered = answer.unwrap_or_else(|_| panic!("the deferred approval was lost"));
        let response = &answered["harness_response"];
        assert_eq!(response["approval_reuse_status"], json!("accepted"));
    }
}

/// When the daemon spent the approval first, as it does once a stalled
/// direct call lets the bridge start it, the late direct answer cannot spend
/// it again and defers.
#[cfg(unix)]
#[test]
fn an_answer_the_daemon_beat_defers() {
    let (first, second) = consume_with("consume-raced", true, false, |ledger| {
        let mut daemon = PENDING.with(|pending| pending.borrow().clone()).unwrap();
        daemon.request_id = "daemon-settle".to_owned();
        let settled = crate::guard_store_op::evaluate(&daemon).map(|(payload, _)| payload);
        assert!(matches!(settled, Ok(Value::String(outcome)) if outcome == "allowed"));
        assert!(!commit(None));
        drop(ledger);
    });
    assert!(first.is_ok());
    assert!(matches!(second, Err(HookDirectDefer::ReviewQueue)));
}

#[cfg(unix)]
#[test]
fn an_approve_once_answers_one_retry() {
    let (first, second) = consume_with("consume-once", true, false, final_answer);
    let answered = first.unwrap_or_else(|_| panic!("the approve-once retry deferred"));
    let response = &answered["harness_response"];
    assert_eq!(response["approval_reuse_status"], json!("accepted"));
    assert_eq!(
        response["hookSpecificOutput"]["permissionDecision"],
        json!("allow")
    );
    // Spent, so the retry reaches the inbox, which a home that published no
    // review facts leaves to the daemon.
    assert!(matches!(second, Err(HookDirectDefer::ReviewQueue)));
}

#[cfg(unix)]
#[test]
fn a_review_without_an_approval_defers() {
    let (first, second) = consume_with("consume-none", false, false, final_answer);
    assert!(matches!(first, Err(HookDirectDefer::SavedDecision)));
    assert!(matches!(second, Err(HookDirectDefer::SavedDecision)));
}

#[cfg(unix)]
#[test]
fn a_keep_blocked_answers_repeated_retries_without_queueing() {
    let (first, second) = consume_with("consume-block", true, true, final_answer);
    for answer in [first, second] {
        let response = answer.expect("a matching refusal must not defer");
        let response = &response["harness_response"];
        assert_eq!(response["approval_reuse_status"], "blocked");
        assert_eq!(response["reason_code"], "native_review_user_block");
        assert_eq!(response["prompted"], false);
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(response.get("approval_request_id").is_none());
    }
}
