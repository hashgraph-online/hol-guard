//! The drain records what a direct answer left to the daemon, starting the
//! writer with the bound daemon's store source.

use std::path::Path;

use serde_json::{json, Value};

use super::tests::{activities_accepted, answered, receipts_accepted, store_home, writer};
use super::*;
use crate::hook_direct_evidence::HookDirectEvidenceDrainRequestV1;

/// Drain `queue` for `home` as the daemon does, without acknowledging.
fn drained(queue: &DirectEvidenceQueue, home: &Path, source: Option<&str>) -> Value {
    let request = HookDirectEvidenceDrainRequestV1 {
        guard_home: home.to_string_lossy().into_owned(),
        max_records: None,
        ack_through: None,
        ack_epoch: None,
    };
    serde_json::from_slice(&crate::hook_direct_evidence::drain(&request, queue, source).unwrap())
        .unwrap()
}

/// A direct `PreToolUse` allow whose activity the daemon would record.
fn allowed(edge: &GuardHookEdgeResultV2) -> Value {
    json!({
        "harness": "claude-code",
        "event": "PreToolUse",
        "receipt": serde_json::to_value(&edge.receipt).unwrap(),
        "payload": {"tool_name": "Bash", "tool_input": {"command": "pwd"}},
        "harness_response": {"policy_action": "allow"},
    })
}

/// The page leaves out a record it left the daemon nothing to record for,
/// while its cursor still covers it.
fn assert_settled(page: &Value) {
    assert_eq!(page["records"], json!([]), "{page}");
    assert!(page["through"].as_u64().is_some(), "{page}");
    assert_eq!(page["remaining"], json!(0), "{page}");
}

#[test]
fn the_resident_keeps_unwritten_evidence_and_commits_it_once_when_the_writer_returns() {
    let home = store_home("native-commit-unwritten-retry");
    let (_, edge) = answered(&home, true);
    let queue = DirectEvidenceQueue::default();
    assert!(offer_direct(&queue, &home, allowed(&edge), true));
    let attempt = |source| {
        crate::hook_direct_evidence::commit_test_batch(home.to_str().unwrap(), &queue, source)
    };

    assert_eq!(attempt(None).unwrap_err(), "direct_hook_evidence_unhandled");
    let committed: Value = serde_json::from_slice(&attempt(Some("guard")).unwrap()).unwrap();
    assert_eq!(committed["schema"], "guard-hook-direct-evidence-batch.v1");
    assert_eq!(committed["record_count"], json!(1));
    assert_eq!(committed["more"], json!(false));
    assert!(committed.get("records").is_none());
    assert!(committed.get("through").is_none());

    let repeated: Value = serde_json::from_slice(&attempt(Some("guard")).unwrap()).unwrap();
    assert_eq!(repeated["record_count"], json!(0));
    assert_eq!(receipts_accepted(&home), json!(1));
    assert_eq!(activities_accepted(&home), json!(1));
    writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
}

#[test]
fn the_drain_records_what_a_direct_answer_left_once_and_leaves_it_off_the_page() {
    let home = store_home("drain-records-leftovers");
    let (_, edge) = answered(&home, true);
    let queue = DirectEvidenceQueue::default();
    assert!(offer_direct(&queue, &home, allowed(&edge), true));
    let page = drained(&queue, &home, Some("guard"));
    assert_settled(&page);
    assert!(page.get("store_fatal").is_none());
    // A page sent again records nothing twice and still leaves it out.
    assert_settled(&drained(&queue, &home, Some("guard")));
    assert_eq!(receipts_accepted(&home), json!(1));
    assert_eq!(activities_accepted(&home), json!(1));
    writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
}

#[test]
fn the_drain_records_only_the_receipt_when_the_binding_kept_the_activity() {
    let home = store_home("drain-records-receipt-only");
    let (_, edge) = answered(&home, true);
    let queue = DirectEvidenceQueue::default();
    assert!(offer_direct(&queue, &home, allowed(&edge), false));
    let records = drained(&queue, &home, Some("guard"))["records"].clone();
    assert_eq!(records[0][DIRECT_RECEIPT_RECORDED], json!(true));
    assert!(records[0].get(DIRECT_ACTIVITY_RECORDED).is_none());
    assert_eq!(receipts_accepted(&home), json!(1));
    assert_eq!(activities_accepted(&home), json!(0));
    writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
}

#[test]
fn a_drain_without_a_bound_source_leaves_everything_to_the_daemon() {
    let home = store_home("drain-records-unbound");
    let (_, edge) = answered(&home, true);
    let queue = DirectEvidenceQueue::default();
    assert!(offer_direct(&queue, &home, allowed(&edge), true));
    let records = drained(&queue, &home, None)["records"].clone();
    assert!(records[0].get(DIRECT_RECEIPT_RECORDED).is_none());
    assert_eq!(
        writer(&home, json!({"action": "stats"}))["payload"]["running"],
        json!(false)
    );
}

#[test]
fn the_drain_finishes_an_activity_the_answer_left_behind_its_receipt() {
    let home = store_home("drain-records-activity-left");
    super::tests::start_writer(&home);
    let (_, edge) = answered(&home, true);
    let queue = DirectEvidenceQueue::default();
    // The writer took the receipt as the hook answered and left the activity.
    let record = allowed(&edge);
    assert!(queue
        .try_offer_recorded(
            record,
            &[DIRECT_RECEIPT_RECORDED, DIRECT_ACTIVITY_RECORDED],
            true,
            |record| {
                let receipt = record["receipt"].as_object().unwrap();
                crate::hook_evidence_writer_op::record_direct(&home, |writer| {
                    usize::from(writer.submit_native_decision_receipt(receipt))
                })
                .unwrap()
            },
        )
        .is_ok());
    assert_settled(&drained(&queue, &home, Some("guard")));
    assert_eq!(receipts_accepted(&home), json!(1));
    // The writer was started with one activity; the drain queued this one.
    assert_eq!(activities_accepted(&home), json!(2));
    writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
}

#[test]
fn the_drain_records_a_fence_wait_once_as_the_daemon_window_would() {
    let home = store_home("drain-records-fence-wait");
    let store = rusqlite::Connection::open(home.join("guard.db")).unwrap();
    store
        .execute_batch(
            "create table guard_events (event_id integer primary key autoincrement, \
             event_name text not null, payload_json text not null, occurred_at text not null)",
        )
        .unwrap();
    let (_, edge) = answered(&home, true);
    let queue = DirectEvidenceQueue::default();
    let mut record = allowed(&edge);
    record["fence_wait_ms"] = json!(300);
    assert!(offer_direct(&queue, &home, record, true));
    assert_settled(&drained(&queue, &home, Some("guard")));
    // A page sent again records no second window.
    assert_settled(&drained(&queue, &home, Some("guard")));
    assert_eq!(receipts_accepted(&home), json!(1));
    writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
    let rows: Vec<(String, String, String)> = store
        .prepare("select event_name, payload_json, occurred_at from guard_events")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let [(name, payload, occurred_at)] = rows.as_slice() else {
        panic!("one window event, got {rows:?}");
    };
    assert_eq!(name, "policy_source_fence_window");
    let payload: Value = serde_json::from_str(payload).unwrap();
    assert_eq!(payload["ended_at"], json!(occurred_at));
    assert_eq!(payload["absorbed_calls"], json!(1));
    assert_eq!(payload["exhausted_calls"], json!(0));
    assert!(payload["started_at"].as_str().unwrap() < occurred_at.as_str());
}

#[cfg(unix)]
#[test]
fn the_drain_seals_a_codex_receipt_once_while_the_capture_is_on() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let home = store_home("drain-records-capture");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    let now = crate::binding_capture_op::now_seconds();
    assert!(crate::binding_capture_fs::initialize_marker(
        &home,
        "run-1",
        now as i64 + 600,
        None,
        None,
        now
    )
    .is_some());
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "pwd"},
        "tool_use_id": "call-1",
    });
    let mut envelope = crate::edge::tests::envelope("PreToolUse", payload.clone());
    envelope.harness = "codex".to_owned();
    let edge: GuardHookEdgeResultV2 =
        serde_json::from_slice(&crate::edge::tests::evaluate_isolated(envelope).unwrap()).unwrap();
    let mut record = allowed(&edge);
    record["harness"] = json!("codex");
    record["payload"] = payload;
    let queue = DirectEvidenceQueue::default();
    assert!(offer_direct(&queue, &home, record, true));
    // A cold writer can spend the first page's capture budget before it seals
    // the receipt. Poll the same retained queue until native capture completes.
    let deadline = Instant::now() + Duration::from_secs(5);
    let settled = loop {
        let request = HookDirectEvidenceDrainRequestV1 {
            guard_home: home.to_string_lossy().into_owned(),
            max_records: None,
            ack_through: None,
            ack_epoch: None,
        };
        match crate::hook_direct_evidence::drain(&request, &queue, Some("guard")) {
            Ok(page) => break serde_json::from_slice(&page).unwrap(),
            Err(error) => assert_eq!(error, "direct_hook_evidence_unhandled"),
        }
        // A native capture that missed this page's time budget is still
        // native-owned, not raw work the old reader can independently seal.
        assert_eq!(queue.pending_len(), 1);
        assert!(Instant::now() < deadline, "capture was never settled");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_settled(&settled);
    // A page sent again seals nothing twice.
    assert_settled(&drained(&queue, &home, Some("guard")));
    let rows = std::fs::read_to_string(home.join("diagnostics/codex-binding-capture.run-1.jsonl"))
        .unwrap();
    assert_eq!(rows.lines().count(), 1, "{rows}");
    assert!(rows.contains("\"route\":\"native_worker\""), "{rows}");
    writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
}

#[test]
fn the_drain_leaves_a_codex_receipt_uncaptured_while_the_capture_is_off() {
    let home = store_home("drain-records-capture-off");
    let (_, edge) = answered(&home, true);
    let mut record = allowed(&edge);
    record["harness"] = json!("codex");
    let queue = DirectEvidenceQueue::default();
    assert!(offer_direct(&queue, &home, record, true));
    // The daemon's capture would seal nothing without the marker either.
    assert_settled(&drained(&queue, &home, Some("guard")));
    assert!(!home.join("diagnostics").exists());
    writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
}

#[test]
fn the_drain_raises_a_connector_setup_notice_once() {
    let home = store_home("drain-raises-connector-notice");
    let (_, edge) = answered(&home, true);
    let mut record = allowed(&edge);
    // A stored row the store does not hold raises nothing, so no notice shows.
    record["connector_setup_notice"] =
        json!({"request_id": "req-missing", "connector_name": "Example CLI"});
    let queue = DirectEvidenceQueue::default();
    // The binding keeps the activity, so the record stays on the page.
    assert!(offer_direct(&queue, &home, record, false));
    let records = drained(&queue, &home, Some("guard"))["records"].clone();
    assert_eq!(records[0]["connector_notice_raised"], json!(true));
    writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
}

#[test]
fn the_drain_marks_no_notice_a_record_does_not_name() {
    let home = store_home("drain-no-connector-notice");
    let (_, edge) = answered(&home, true);
    let queue = DirectEvidenceQueue::default();
    assert!(offer_direct(&queue, &home, allowed(&edge), false));
    let records = drained(&queue, &home, Some("guard"))["records"].clone();
    assert!(records[0].get("connector_notice_raised").is_none());
    writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
}

#[test]
fn the_resident_settles_an_activity_the_writer_refuses_instead_of_retrying_it() {
    let home = store_home("native-commit-refused-activity");
    let (_, edge) = answered(&home, true);
    let queue = DirectEvidenceQueue::default();
    // The writer's journal refuses this policy action, so no retry can ever
    // record the activity; the receipt beside it is still recorded.
    let mut record = allowed(&edge);
    record["harness_response"] = json!({"policy_action": "not-a-guard-action"});
    assert!(queue.offer_answer(record, true));

    let committed: Value = serde_json::from_slice(
        &crate::hook_direct_evidence::commit_test_batch(
            home.to_str().unwrap(),
            &queue,
            Some("guard"),
        )
        .expect("a refused activity must not leave the page unhandled"),
    )
    .unwrap();
    assert_eq!(committed["record_count"], json!(1), "{committed}");
    assert_eq!(committed["more"], json!(false), "{committed}");
    assert_eq!(queue.pending_len(), 0);
    assert_eq!(receipts_accepted(&home), json!(1));
    assert_eq!(activities_accepted(&home), json!(0));
    assert_eq!(
        writer(&home, json!({"action": "stats"}))["payload"]["dropped"],
        json!(1)
    );
    writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}));
}

/// Hold the real writer after its first queued activity leaves admission, but
/// before persistence. The timeout override still delegates to the native
/// implementation; no evidence store or submission result is mocked.
type ActivityGate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

struct ParkFirstActivity(std::sync::Mutex<Option<ActivityGate>>);

impl guard_command::hook_evidence_writer::SqliteTimeoutApi for ParkFirstActivity {
    fn sqlite_timeout_override(
        &self,
        timeout_ms: std::num::NonZeroU32,
    ) -> Box<dyn std::any::Any + Send> {
        if let Some((entered, released)) = self.0.lock().unwrap().take() {
            entered.send(()).expect("writer fixture entered");
            // Bound the fixture even on assertion panic.
            let _ = released.recv_timeout(std::time::Duration::from_secs(15));
        }
        guard_command::hook_evidence_writer::SqliteTimeoutApi::sqlite_timeout_override(
            &crate::hook_evidence_store_timeout::NativeSqliteTimeout,
            timeout_ms,
        )
    }
}

const CORRELATED_ID: &str = "toolu_01R4q8Yt2mZ6nP3x";

fn ordered_pre(padding: usize) -> Value {
    json!({
        "harness": "claude-code",
        "event": "PreToolUse",
        "payload": {
            "tool_name": "Bash", "tool_input": {"command": "pwd"},
            "tool_use_id": CORRELATED_ID, "fixture_padding": "x".repeat(padding),
        },
        "harness_response": {"policy_action": "allow"},
    })
}

// These fields are required by the historical Python page consumer before it
// will write activity. The internal resident `activity` bit is not on its wire.
fn legacy_ordered_pre(home: &Path) -> Value {
    let mut pre = ordered_pre(0);
    pre["workspace"] = json!(home);
    pre["home_dir"] = json!(home);
    pre
}

fn ordered_post() -> Value {
    json!({
        "harness": "claude-code",
        "event": "PostToolUse",
        "payload": {
            "tool_name": "Bash", "tool_input": {"command": "pwd"},
            "tool_use_id": CORRELATED_ID, "exit_code": 0,
        },
    })
}

fn ordered_page(
    queue: &DirectEvidenceQueue,
    home: &Path,
    max: usize,
    ack: Option<u64>,
    epoch: Option<String>,
) -> Result<Value, String> {
    let request = HookDirectEvidenceDrainRequestV1 {
        guard_home: home.to_string_lossy().into_owned(),
        max_records: Some(max),
        ack_through: ack,
        ack_epoch: epoch,
    };
    crate::hook_direct_evidence::drain(&request, queue, Some("guard"))
        .map(|bytes| serde_json::from_slice(&bytes).unwrap())
}

fn assert_one_confirmed_pre(home: &Path, total: i64) {
    let db = rusqlite::Connection::open(home.join("guard.db")).unwrap();
    let rows: Vec<String> = db
        .prepare("select execution_status from command_activity where policy_action = 'allow'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows, ["confirmed_success"]);
    let total_rows: i64 = db
        .query_row("select count(*) from command_activity", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(total_rows, total, "duplicate or unpaired execution");
}

#[test]
fn a_backpressured_pre_keeps_the_matching_post_in_order_across_legacy_pages() {
    let home = store_home("direct-fifo-pressure");
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (released_tx, released_rx) = std::sync::mpsc::channel();
    crate::hook_evidence_writer_op::install_bounded_test_writer(
        &home,
        64 * 1024,
        Box::new(ParkFirstActivity(std::sync::Mutex::new(Some((
            entered_tx,
            released_rx,
        ))))),
    );
    super::tests::start_writer(&home);
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    // Occupy enough bytes that the pre (30 KiB) cannot fit, but the matching
    // small post can. Both would fit into an empty real writer.
    let filler = writer(
        &home,
        json!({
            "action": "submit_command_activity",
            "harness": "claude-code",
            "event": "PostToolUse",
            "payload": {
                "tool_name": "Bash", "tool_input": {"command": "pwd"},
                "fixture_padding": "x".repeat(50 * 1024),
            },
            "succeeded": true,
        }),
    );
    assert_eq!(filler["payload"]["queued"], true);
    let queue = DirectEvidenceQueue::default();
    assert!(queue.offer_answer(ordered_pre(30 * 1024), true));
    assert!(queue.offer_answer(ordered_post(), true));

    assert_eq!(
        ordered_page(&queue, &home, 1, None, None).unwrap_err(),
        "direct_hook_evidence_unhandled"
    );
    assert_eq!(
        ordered_page(&queue, &home, 2, None, None).unwrap_err(),
        "direct_hook_evidence_unhandled"
    );
    assert_eq!(
        activities_accepted(&home),
        2,
        "post overtook its retained pre"
    );
    assert_eq!(queue.pending_len(), 2);
    assert_eq!(
        crate::hook_direct_evidence::commit_test_batch(
            home.to_str().unwrap(),
            &queue,
            Some("guard")
        )
        .unwrap_err(),
        "direct_hook_evidence_unhandled",
    );
    assert_eq!(activities_accepted(&home), 2);
    assert_eq!(queue.pending_len(), 2);
    let unbound = HookDirectEvidenceDrainRequestV1 {
        guard_home: home.to_string_lossy().into_owned(),
        max_records: Some(2),
        ack_through: None,
        ack_epoch: None,
    };
    assert_eq!(
        crate::hook_direct_evidence::drain(&unbound, &queue, None).unwrap_err(),
        "direct_hook_evidence_unhandled",
        "source loss must not transfer retained native activity to the old client",
    );
    assert_eq!(queue.pending_len(), 2);
    released_tx.send(()).unwrap();
    // The first native writer must finish both fixture activities before the
    // retry; our direct records have never been acknowledged by a page.
    assert_eq!(
        writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}))["payload"]["drained"],
        true
    );
    let first = ordered_page(&queue, &home, 1, None, None).unwrap();
    assert_eq!(first["records"], json!([]));
    assert_eq!(first["through"], 1);
    let second = ordered_page(
        &queue,
        &home,
        1,
        Some(1),
        first["epoch"].as_str().map(str::to_owned),
    )
    .unwrap();
    assert_settled(&second);
    let repeated = ordered_page(&queue, &home, 1, None, None).unwrap();
    assert_eq!(second, repeated);
    assert_eq!(activities_accepted(&home), 2);
    assert_eq!(
        writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}))["payload"]["drained"],
        true
    );
    assert_one_confirmed_pre(&home, 3);
}

#[test]
fn a_fast_receipt_bearing_post_waits_for_the_retained_pre() {
    let home = store_home("direct-fifo-fast");
    // The command-activity vector DB intentionally omits receipt tables.
    // Add the existing Python-captured receipt schema so the real writer
    // must persist that fast-path receipt, not merely admit or drop it.
    let receipt_vectors: Value = serde_json::from_str(include_str!(
        "../testdata/guard_store/native_receipt_vectors.json"
    ))
    .unwrap();
    let db = rusqlite::Connection::open(home.join("guard.db")).unwrap();
    for statement in receipt_vectors["schema_sql"].as_array().unwrap() {
        db.execute_batch(statement.as_str().unwrap()).unwrap();
    }
    drop(db);
    let queue = DirectEvidenceQueue::default();
    assert!(queue.offer_answer(ordered_pre(0), true));
    super::tests::start_writer(&home);
    let envelope = crate::edge::tests::envelope("PostToolUse", ordered_post()["payload"].clone());
    let edge: GuardHookEdgeResultV2 =
        serde_json::from_slice(&crate::edge::tests::evaluate_isolated(envelope).unwrap()).unwrap();
    let mut post = ordered_post();
    post["receipt"] = serde_json::to_value(&edge.receipt).unwrap();
    assert!(offer_direct(&queue, &home, post, true));
    assert_eq!(receipts_accepted(&home), 1);
    assert_eq!(
        activities_accepted(&home),
        1,
        "fast post overtook retained pre"
    );
    assert_settled(&drained(&queue, &home, Some("guard")));
    assert_settled(&drained(&queue, &home, Some("guard")));
    assert_eq!(receipts_accepted(&home), 1);
    assert_eq!(activities_accepted(&home), 3);
    assert_eq!(
        writer(&home, json!({"action": "stop", "timeout_seconds": 10.0}))["payload"]["drained"],
        true
    );
    assert_one_confirmed_pre(&home, 2);
    let db = rusqlite::Connection::open(home.join("guard.db")).unwrap();
    let receipts: i64 = db
        .query_row(
            "select count(*) from native_hook_decision_receipts",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(receipts, 1);
}

#[test]
fn a_legacy_exposed_pre_stays_with_its_client_until_the_issued_cursor_is_acknowledged() {
    let home = store_home("direct-fifo-legacy-owner");
    let queue = DirectEvidenceQueue::default();
    let pre = legacy_ordered_pre(&home);
    assert!(queue.offer_answer(pre.clone(), true));
    let old_page = drained(&queue, &home, None);
    assert_eq!(old_page["records"], json!([pre.clone()]));
    assert_eq!(old_page["through"], 1);
    let epoch = old_page["epoch"].as_str().unwrap().to_owned();

    // A source appears while the old peer still holds the raw pre answer.
    // The writer can accept records now, but neither a legacy retry nor a
    // native commit may take ownership or let the post overtake that pre.
    super::tests::start_writer(&home);
    assert!(queue.offer_answer(ordered_post(), true));
    let prefix = ordered_page(&queue, &home, 2, None, None).unwrap();
    assert_eq!(prefix["through"], 1);
    assert_eq!(prefix["remaining"], 1);
    assert_eq!(prefix["records"], json!([pre.clone()]));
    assert_eq!(activities_accepted(&home), 1);
    assert_eq!(
        crate::hook_direct_evidence::commit_test_batch(
            home.to_str().unwrap(),
            &queue,
            Some("guard")
        )
        .unwrap_err(),
        "direct_hook_evidence_unhandled",
    );
    assert_eq!(activities_accepted(&home), 1);
    let invalid_ack = ordered_page(&queue, &home, 2, Some(2), Some(epoch.clone())).unwrap();
    assert_eq!(invalid_ack["through"], 1);
    assert_eq!(invalid_ack["records"], json!([pre.clone()]));
    assert_eq!(queue.pending_len(), 2);
    assert_eq!(activities_accepted(&home), 1);

    // The old peer records the pre once and acknowledges its actual issued
    // cursor. The resident can now finish the matching post, and only it.
    let submission = writer(
        &home,
        json!({
            "action": "submit_command_activity",
            "harness": "claude-code",
            "event": "PreToolUse",
            "payload": pre["payload"],
            "policy_action": "allow",
            "succeeded": true,
        }),
    );
    assert_eq!(submission["payload"]["queued"], true);
    let final_page = ordered_page(&queue, &home, 2, Some(1), Some(epoch)).unwrap();
    assert_settled(&final_page);
    assert_eq!(activities_accepted(&home), 3);
    assert_eq!(
        writer(&home, json!({"action":"stop", "timeout_seconds": 10.0}))["payload"]["drained"],
        true
    );
    assert_one_confirmed_pre(&home, 2);
}

#[test]
fn a_legacy_exposed_receipt_is_not_submitted_by_a_new_native_writer() {
    let home = store_home("direct-legacy-receipt-owner");
    let receipt_vectors: Value = serde_json::from_str(include_str!(
        "../testdata/guard_store/native_receipt_vectors.json"
    ))
    .unwrap();
    let db = rusqlite::Connection::open(home.join("guard.db")).unwrap();
    for statement in receipt_vectors["schema_sql"].as_array().unwrap() {
        db.execute_batch(statement.as_str().unwrap()).unwrap();
    }
    drop(db);
    let (_, edge) = answered(&home, true);
    let queue = DirectEvidenceQueue::default();
    let mut record = allowed(&edge);
    record["workspace"] = json!(home);
    record["home_dir"] = json!(home);
    assert!(queue.offer_answer(record.clone(), true));
    let old_page = drained(&queue, &home, None);
    assert_eq!(old_page["through"], 1);
    assert_eq!(old_page["records"][0]["receipt"], record["receipt"]);
    assert!(old_page["records"][0]
        .get(DIRECT_RECEIPT_RECORDED)
        .is_none());
    let epoch = old_page["epoch"].as_str().unwrap().to_owned();
    super::tests::start_writer(&home);
    let replay = ordered_page(&queue, &home, 2, None, None).unwrap();
    assert_eq!(replay["records"], old_page["records"]);
    assert_eq!(receipts_accepted(&home), 0);
    assert_eq!(activities_accepted(&home), 1);
    assert_eq!(
        crate::hook_direct_evidence::commit_test_batch(
            home.to_str().unwrap(),
            &queue,
            Some("guard")
        )
        .unwrap_err(),
        "direct_hook_evidence_unhandled",
    );
    // The old reader, not the new native consumer, completes both writes.
    assert_eq!(
        writer(
            &home,
            json!({"action": "submit_native_decision_receipt", "receipt": record["receipt"]})
        )["payload"]["queued"],
        true
    );
    assert_eq!(
        writer(
            &home,
            json!({"action": "submit_command_activity", "harness": "claude-code", "event": "PreToolUse", "payload": record["payload"], "policy_action": "allow", "succeeded": true})
        )["payload"]["queued"],
        true
    );
    assert_eq!(
        ordered_page(&queue, &home, 2, Some(1), Some(epoch)).unwrap()["records"],
        json!([])
    );
    assert_eq!(queue.pending_len(), 0);
    assert_eq!(receipts_accepted(&home), 1);
    assert_eq!(activities_accepted(&home), 2);
    assert_eq!(
        writer(&home, json!({"action":"stop", "timeout_seconds":10.0}))["payload"]["drained"],
        true
    );
    let db = rusqlite::Connection::open(home.join("guard.db")).unwrap();
    let count: i64 = db
        .query_row(
            "select count(*) from native_hook_decision_receipts",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn a_legacy_pre_with_no_native_activity_request_still_orders_a_fast_post() {
    let home = store_home("direct-legacy-unrequested-pre");
    let receipt_vectors: Value = serde_json::from_str(include_str!(
        "../testdata/guard_store/native_receipt_vectors.json"
    ))
    .unwrap();
    let db = rusqlite::Connection::open(home.join("guard.db")).unwrap();
    for statement in receipt_vectors["schema_sql"].as_array().unwrap() {
        db.execute_batch(statement.as_str().unwrap()).unwrap();
    }
    drop(db);
    let queue = DirectEvidenceQueue::default();
    let pre = legacy_ordered_pre(&home);
    assert!(queue.offer_answer(pre.clone(), false));
    super::tests::start_writer(&home);
    let envelope = crate::edge::tests::envelope("PostToolUse", ordered_post()["payload"].clone());
    let edge: GuardHookEdgeResultV2 =
        serde_json::from_slice(&crate::edge::tests::evaluate_isolated(envelope).unwrap()).unwrap();
    let mut post = ordered_post();
    post["receipt"] = serde_json::to_value(&edge.receipt).unwrap();
    assert!(offer_direct(&queue, &home, post, true));
    assert_eq!(receipts_accepted(&home), 1);
    assert_eq!(
        activities_accepted(&home),
        1,
        "the fast post overtook a possible legacy pre"
    );
    // Before legacy exposure, the pending old-wire-shaped predecessor also
    // prevents a fast activity from racing page encoding.
    let old_page = drained(&queue, &home, None);
    assert_eq!(old_page["records"], json!([pre.clone()]));
    assert!(old_page["records"][0]
        .get(DIRECT_ACTIVITY_RECORDED)
        .is_none());
    assert_eq!(old_page["through"], 1);
    assert_eq!(old_page["remaining"], 1);
    let epoch = old_page["epoch"].as_str().unwrap().to_owned();
    let prefix = ordered_page(&queue, &home, 2, None, None).unwrap();
    assert_eq!(prefix["records"], json!([pre.clone()]));
    assert_eq!(prefix["through"], 1);
    assert_eq!(prefix["remaining"], 1);
    assert_eq!(
        activities_accepted(&home),
        1,
        "the queued post overtook an exposed legacy pre"
    );
    // Like the old marker-aware page consumer, complete the pre activity even
    // though the resident was not asked for it, then send its actual cursor.
    assert_eq!(
        writer(
            &home,
            json!({"action":"submit_command_activity", "harness":"claude-code", "event":"PreToolUse", "payload":pre["payload"], "policy_action":"allow", "succeeded":true})
        )["payload"]["queued"],
        true
    );
    assert_settled(&ordered_page(&queue, &home, 2, Some(1), Some(epoch)).unwrap());
    assert_eq!(receipts_accepted(&home), 1);
    assert_eq!(activities_accepted(&home), 3);
    assert_eq!(
        writer(&home, json!({"action":"stop", "timeout_seconds":10.0}))["payload"]["drained"],
        true
    );
    assert_one_confirmed_pre(&home, 2);
}

#[test]
fn an_omitted_bound_predecessor_can_retire_before_the_native_post() {
    let home = store_home("direct-bound-unrequested-pre");
    let queue = DirectEvidenceQueue::default();
    let pre = legacy_ordered_pre(&home);
    super::tests::start_writer(&home);
    // The binding owns this pre activity and has already recorded it. The
    // queued answer is not requesting an additional native command activity.
    assert_eq!(
        writer(
            &home,
            json!({"action":"submit_command_activity", "harness":"claude-code", "event":"PreToolUse", "payload":pre["payload"], "policy_action":"allow", "succeeded":true})
        )["payload"]["queued"],
        true
    );
    assert!(queue.offer_answer(pre, false));
    assert!(queue.offer_answer(ordered_post(), true));
    let prefix = ordered_page(&queue, &home, 2, None, None).unwrap();
    assert_eq!(prefix["through"], 1);
    assert_eq!(prefix["records"], json!([]));
    assert_eq!(prefix["remaining"], 1);
    assert_eq!(activities_accepted(&home), 2);
    let epoch = prefix["epoch"].as_str().unwrap().to_owned();
    assert_settled(&ordered_page(&queue, &home, 2, Some(1), Some(epoch)).unwrap());
    assert_eq!(activities_accepted(&home), 3);
    assert_eq!(
        writer(&home, json!({"action":"stop", "timeout_seconds":10.0}))["payload"]["drained"],
        true
    );
    assert_one_confirmed_pre(&home, 2);
}
