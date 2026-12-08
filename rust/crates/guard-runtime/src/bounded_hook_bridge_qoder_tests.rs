//! The Qoder answer of the native bounded bridge against a scripted daemon:
//! the approval a `PreToolUse` review waits for, and the deny envelope that
//! stays byte-identical when the wait denies or runs out.

use std::io::BufReader;
use std::net::TcpListener;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use guard_contracts::{GuardStoreRequestV1, GUARD_STORE_REQUEST_SCHEMA};
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::Digest;

use super::*;
use crate::claude_hook_bridge_fixture::{read_request, write_private, write_response, GuardHome};
use crate::guard_store_cmd_vectors_tests::insert_rows;

const TOKEN: &str = "bounded-qoder-token-fixture";
const PRE_TOOL: &[u8] = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash"}"#;
/// The resident-shaped review the daemon answers Qoder with: the deny
/// envelope plus the approval the wait names.
const REVIEW: &str = r#"{"policy_action":"review","reason":"held for review","approval_request_id":"req 1","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"held for review"}}"#;
const ALLOW_DOCUMENT: &str = r#"{"approval_request_id":"req 1","browser_resolution_request_id":"req 1","decision":"allow","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"},"policy_action":"allow","review_hint":"Approval received in HOL Guard. Qoder is resuming this action."}"#;
const VECTORS: &str = include_str!("../testdata/guard_store/native_review_consume_vectors.json");

fn qoder_home(label: &str, port: u16) -> GuardHome {
    let home = GuardHome::new(label);
    write_private(
        &home.state_path,
        &json!({"host": "127.0.0.1", "port": port}).to_string(),
    );
    write_private(&home.home.join(TOKEN_FILE), TOKEN);
    home
}

fn qoder_config(home: &GuardHome) -> BridgeConfig {
    BridgeConfig {
        harness: "qoder".to_owned(),
        guard_home: home.home.clone(),
        timeout: Duration::from_secs(20),
        start_command: Vec::new(),
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

#[test]
fn a_qoder_daemon_post_carries_the_budget_its_bridge_waits() {
    let data = std::str::from_utf8(PRE_TOOL).unwrap();
    // A post made late in the hook's life waits less than the bridge's whole
    // daemon budget, and may only hint what it will actually wait: the daemon
    // admits the review for as long as the hint says, and an answer that
    // arrives after the post gave up would be discarded.
    let transport = Instant::now() + Duration::from_millis(1_500);
    let hinted = hinted_data("qoder", data, transport);
    let parsed: Value = serde_json::from_str(&hinted).unwrap();
    let hinted_ms = parsed["guard_remaining_ms"].as_u64().unwrap();
    assert!(
        hinted_ms <= 1_500,
        "hint {hinted_ms} promises more than this post waits"
    );
    assert!(hinted_ms > 0, "a post with time left hints it");
    assert!(
        hinted_ms < DAEMON_BUDGET.as_millis() as u64,
        "the whole budget is more than this post waits"
    );
    assert_eq!(parsed["hook_event_name"], json!("PreToolUse"));
    // Every other harness sends the payload it read.
    assert_eq!(hinted_data("codex", data, transport), data);
}

/// The store and shared storage gate a daemon home holds, seeded with the
/// resolved Allow once `req 1` names. `spent` also seeds the effect an
/// earlier use of that approval left behind.
fn qoder_store(home: &GuardHome, spent: bool) {
    write_private(&home.home.join("storage-access.lock"), "");
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let scenario = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scenario| scenario["name"] == "once_allow_then_replay")
        .unwrap();
    let connection = Connection::open(home.home.join("guard.db")).unwrap();
    connection.execute_batch("pragma journal_mode=wal").ok();
    connection
        .execute_batch("create table guard_review_outbox_events (stream_sequence integer primary key, payload_hash text not null default '')")
        .unwrap();
    for statement in vectors["schema_sql"].as_array().unwrap() {
        connection
            .execute_batch(statement.as_str().unwrap())
            .unwrap();
    }
    let now = crate::hook_direct::lifecycle::utc_now_isoformat().unwrap();
    let mut rows = scenario["rows"].clone();
    let mut artifact_hash = String::new();
    for row in rows.as_array_mut().unwrap() {
        if row["resolution_action"] == "allow" && row["status"] == "resolved" {
            artifact_hash = row["artifact_hash"].as_str().unwrap().to_owned();
            row["request_id"] = json!("req 1");
            row["resolved_at"] = json!(now);
        }
    }
    insert_rows(&connection, "approval_requests", &rows);
    if spent {
        let (_, approved_iso) =
            crate::guard_store_native_review_consume::instant(Some(&now)).unwrap();
        let effect_key = hex::encode(sha2::Sha256::digest(
            format!("native-review-once-v3\0{artifact_hash}\0{approved_iso}").as_bytes(),
        ));
        insert_rows(
            &connection,
            "guard_continuation_effects",
            &json!([{
                "effect_key": effect_key,
                "request_id": "req 1",
                "evidence_id": artifact_hash,
                "event_name": "native-review.once-consumed",
                "created_at": now,
            }]),
        );
    }
}

/// One store op against the fixture home, as the bridge's claim runs it.
fn store_call(home: &GuardHome, args: &Value, method: &str) -> Value {
    let request = GuardStoreRequestV1 {
        schema: GUARD_STORE_REQUEST_SCHEMA.to_owned(),
        request_id: "qoder-fixture".to_owned(),
        store_path: home.home.join("guard.db").to_string_lossy().into_owned(),
        guard_home: home.home_text().to_owned(),
        method: method.to_owned(),
        source: "guard".to_owned(),
        busy_timeout_ms: 5000,
        args: args.as_object().unwrap().clone(),
    };
    let bytes = crate::guard_store_op::evaluate_guard_store_request(&request).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// Answer each request in turn with the next of `answers`, and return the
/// targets asked for.
fn serve(listener: TcpListener, answers: Vec<&'static str>) -> JoinHandle<Vec<String>> {
    std::thread::spawn(move || {
        let mut targets = Vec::new();
        for body in answers {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut writer = stream.try_clone().unwrap();
            let Some(request) = read_request(&mut BufReader::new(stream)) else {
                break;
            };
            assert_eq!(request.header("X-Guard-Token"), Some(TOKEN));
            targets.push(request.target);
            write_response(&mut writer, 200, body, true);
        }
        targets
    })
}

fn respond(stdout: &str, exit_code: i32) -> Route {
    Route::Respond {
        stdout: stdout.to_owned(),
        stderr: String::new(),
        exit_code,
    }
}

#[test]
fn an_approved_qoder_review_lets_the_call_through() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve(
        listener,
        vec![
            REVIEW,
            r#"{"request_id":"req 1","status":"pending"}"#,
            r#"{"request_id":"req 1","status":"resolved","resolution_action":"allow"}"#,
        ],
    );
    let home = qoder_home("bounded-qoder-allow", port);
    qoder_store(&home, false);

    let route = route_hook(&qoder_config(&home), PRE_TOOL, soon());

    assert_eq!(route, respond(ALLOW_DOCUMENT, 0));
    assert_eq!(
        daemon.join().unwrap(),
        [
            "/v1/hooks/qoder",
            "/v1/requests/req%201",
            "/v1/requests/req%201"
        ]
    );
}

/// The allow the wait resumes on spends the Allow once it used: a second
/// claim of the same approval is refused, so an identical retry cannot run
/// the call again on it.
#[test]
fn a_qoder_live_resume_spends_the_allow_once() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve(
        listener,
        vec![
            REVIEW,
            r#"{"request_id":"req 1","status":"resolved","resolution_action":"allow"}"#,
        ],
    );
    let home = qoder_home("bounded-qoder-spend", port);
    qoder_store(&home, false);

    let route = route_hook(&qoder_config(&home), PRE_TOOL, soon());

    assert_eq!(route, respond(ALLOW_DOCUMENT, 0));
    daemon.join().unwrap();
    let claim = json!({
        "request_id": "req 1",
        "now": crate::hook_direct::lifecycle::utc_now_isoformat().unwrap(),
    });
    let reply = store_call(&home, &claim, "spend_native_review_live_resume");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], false, "the resume already spent it");
}

/// An Allow once an earlier use already spent cannot resume a second call:
/// the wait keeps the daemon's deny envelope byte-identical.
#[test]
fn a_spent_qoder_approval_keeps_the_deny_envelope() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve(
        listener,
        vec![
            REVIEW,
            r#"{"request_id":"req 1","status":"resolved","resolution_action":"allow"}"#,
        ],
    );
    let home = qoder_home("bounded-qoder-spent", port);
    qoder_store(&home, true);

    let route = route_hook(&qoder_config(&home), PRE_TOOL, soon());

    assert_eq!(route, respond(REVIEW, 0));
    assert_eq!(daemon.join().unwrap().len(), 2);
}

#[test]
fn a_denied_qoder_review_keeps_its_deny_envelope() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve(
        listener,
        vec![
            REVIEW,
            r#"{"request_id":"req 1","status":"resolved","resolution_action":"deny"}"#,
        ],
    );
    let home = qoder_home("bounded-qoder-deny", port);

    let route = route_hook(&qoder_config(&home), PRE_TOOL, soon());

    assert_eq!(route, respond(REVIEW, 0));
    assert_eq!(daemon.join().unwrap().len(), 2);
}

#[test]
fn a_qoder_review_left_pending_keeps_its_deny() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let home = qoder_home("bounded-qoder-pending", port);
    // The render reserve leaves a 4-second hook a 1-second wait.
    let config = BridgeConfig {
        timeout: Duration::from_secs(4),
        ..qoder_config(&home)
    };
    let pending = r#"{"request_id":"req 1","status":"pending"}"#;
    let daemon = serve(listener, vec![REVIEW, pending]);

    let route = route_hook(&config, PRE_TOOL, Instant::now() + config.timeout);

    assert_eq!(route, respond(REVIEW, 0));
    // Later reads find no daemon, and the wait still ends with the hook.
    assert_eq!(daemon.join().unwrap().len(), 2);
}

/// The claim's answer-by time leaves the work after a committed spend its
/// reserve: a deadline inside that reserve gives the store no time to answer,
/// so the claim is refused instead of spending an allow the hook cannot render.
#[test]
fn a_qoder_claim_leaves_the_post_spend_reserve() {
    let now_ms = 1_000;
    let inside = Instant::now() + Duration::from_millis(1_500);
    assert_eq!(muse::claim_answer_by(now_ms, inside), now_ms);
    let outside = Instant::now() + Duration::from_secs(5);
    let left = muse::claim_answer_by(now_ms, outside) - now_ms;
    assert!((2_900..=3_000).contains(&left), "{left}");
}

#[test]
fn qoder_answers_that_do_not_wait_render_unchanged() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve(listener, vec![r#"{"policy_action":"allow"}"#]);
    let home = qoder_home("bounded-qoder-plain-allow", port);

    let route = route_hook(&qoder_config(&home), PRE_TOOL, soon());

    assert_eq!(
        route,
        respond(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#,
            0
        )
    );
    assert_eq!(daemon.join().unwrap(), ["/v1/hooks/qoder"]);
}

/// A claim whose post-commit outbox read fails still resumes: the spend is
/// already durable, so keeping the deny would burn the approval the identical
/// retry can no longer use. The resume must not depend on that read.
#[test]
fn a_qoder_claim_whose_outbox_read_fails_still_resumes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve(
        listener,
        vec![
            REVIEW,
            r#"{"request_id":"req 1","status":"resolved","resolution_action":"allow"}"#,
        ],
    );
    let home = qoder_home("bounded-qoder-outbox-fail", port);
    qoder_store(&home, false);
    // A wake-state table the post-commit generation read cannot query: the
    // claim commits its spend, then that read errors.
    Connection::open(home.home.join("guard.db"))
        .unwrap()
        .execute_batch(
            "drop table if exists guard_review_outbox_wake_state; \
             create table guard_review_outbox_wake_state (singleton integer primary key)",
        )
        .unwrap();

    let route = route_hook(&qoder_config(&home), PRE_TOOL, soon());

    assert_eq!(route, respond(ALLOW_DOCUMENT, 0));
    daemon.join().unwrap();
    // The spend committed, so the identical retry is refused.
    let claim = json!({
        "request_id": "req 1",
        "now": crate::hook_direct::lifecycle::utc_now_isoformat().unwrap(),
    });
    let reply = store_call(&home, &claim, "spend_native_review_live_resume");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], false, "the resume already spent it");
}
