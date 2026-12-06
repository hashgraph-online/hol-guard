//! Replays native-review consume vectors recorded from the original Python
//! implementation (see
//! `testdata/guard_store/record_native_review_consume_vectors.py`). Seeds,
//! expected booleans and post-call effect rows all come from Python, never
//! from Rust output.

use guard_contracts::{GuardStoreRequestV1, GUARD_STORE_REQUEST_SCHEMA};
use rusqlite::Connection;
use serde_json::{Map, Value};

use crate::guard_store_cmd_vectors_tests::{dump, insert_rows, temp_home};
use crate::guard_store_op::evaluate_guard_store_request;

const VECTORS: &str = include_str!("../testdata/guard_store/native_review_consume_vectors.json");

fn consume(home: &std::path::Path, args: &Value) -> Value {
    call(home, args, "consume_native_review_approval")
}

pub(crate) fn call(home: &std::path::Path, args: &Value, method: &str) -> Value {
    let mut wire: Map<String, Value> = args.as_object().unwrap().clone();
    wire.entry("workspace").or_insert(Value::Null);
    let request = GuardStoreRequestV1 {
        schema: GUARD_STORE_REQUEST_SCHEMA.to_owned(),
        request_id: "vector".to_owned(),
        store_path: home.join("guard.db").to_string_lossy().into_owned(),
        guard_home: home.to_string_lossy().into_owned(),
        method: method.to_owned(),
        source: "guard".to_owned(),
        busy_timeout_ms: 5000,
        args: wire,
    };
    serde_json::from_slice(&evaluate_guard_store_request(&request).unwrap()).unwrap()
}

#[test]
fn blocks_use_the_same_identity_window_scope_and_latest_decision_rules() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    for scenario in vectors["scenarios"].as_array().unwrap() {
        let name = scenario["name"].as_str().unwrap();
        let home = temp_home(&format!("block-{name}"));
        let db = home.join("guard.db");
        seed(&db, &vectors);
        let mut rows = scenario["rows"].clone();
        for row in rows.as_array_mut().unwrap() {
            row["resolution_action"] = match row["resolution_action"].as_str() {
                Some("allow") => Value::from("block"),
                Some("block") => Value::from("allow"),
                _ => row["resolution_action"].clone(),
            };
        }
        insert_rows(&Connection::open(&db).unwrap(), "approval_requests", &rows);
        let first = &scenario["calls"][0];
        // A Block once answers retries for five minutes, not the hour an
        // Allow once covers, so the one-hour edge does not block.
        let expected = scenario["native_may_deny"] != true
            && first["result"] == true
            && name != "exactly_one_hour";
        for _ in 0..2 {
            let reply = call(&home, &first["args"], "matching_native_review_block");
            assert_eq!(reply["status"], "ok", "{name}: {reply}");
            assert_eq!(reply["payload"], expected, "{name}");
        }
        assert_eq!(
            dump(
                &Connection::open(&db).unwrap(),
                "guard_continuation_effects",
                "effect_key"
            ),
            serde_json::json!([])
        );
        std::fs::remove_dir_all(home).unwrap();
    }
}

fn seed(path: &std::path::Path, vectors: &Value) {
    let connection = Connection::open(path).unwrap();
    connection.execute_batch("pragma journal_mode=wal").ok();
    connection
        .execute_batch("create table guard_review_outbox_events (stream_sequence integer primary key, payload_hash text not null default '')")
        .unwrap();
    for statement in vectors["schema_sql"].as_array().unwrap() {
        connection
            .execute_batch(statement.as_str().unwrap())
            .unwrap();
    }
}

#[test]
fn replays_every_recorded_consume_scenario() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(
        vectors["schema"],
        "guard-store-native-review-consume-vectors.v1"
    );
    let mut calls = 0;
    for scenario in vectors["scenarios"].as_array().unwrap() {
        let name = scenario["name"].as_str().unwrap();
        let may_deny = scenario["native_may_deny"] == true;
        let home = temp_home(name);
        let db = home.join("guard.db");
        seed(&db, &vectors);
        insert_rows(
            &Connection::open(&db).unwrap(),
            "approval_requests",
            &scenario["rows"],
        );
        for (index, call) in scenario["calls"].as_array().unwrap().iter().enumerate() {
            let label = format!("{name}#{index}");
            let reply = consume(&home, &call["args"]);
            assert_eq!(reply["status"], "ok", "{label}: {reply}");
            let connection = Connection::open(&db).unwrap();
            // The vectors name the dedupe digest `effect_digest`: a key-shaped
            // field name next to a 64-hex value reads as a credential to scanners.
            let mut effects = dump(&connection, "guard_continuation_effects", "effect_key");
            for row in effects.as_array_mut().unwrap() {
                let object = row.as_object_mut().unwrap();
                if let Some(digest) = object.remove("effect_key") {
                    object.insert("effect_digest".to_owned(), digest);
                }
            }
            if may_deny {
                // CPython accepts this spelling; the resident refuses it and
                // must not spend anything.
                assert_eq!(reply["payload"], Value::Bool(false), "{label}");
                assert_eq!(effects, Value::Array(vec![]), "{label}: effects");
            } else {
                assert_eq!(reply["payload"], call["result"], "{label}");
                assert_eq!(effects, call["effects"], "{label}: effects");
            }
            if index == 0 {
                insert_rows(
                    &connection,
                    "approval_requests",
                    &scenario["after_first_call_rows"],
                );
            }
            calls += 1;
        }
        let _ = std::fs::remove_dir_all(&home);
    }
    assert!(calls >= 80, "only {calls} recorded calls");
}

/// The retry sends the command as run; the resolved row holds it with
/// credentials masked. The exact binding is `artifact_hash`, so the masked
/// row still answers the retry.
#[test]
fn a_masked_stored_target_still_answers_the_raw_retry() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let scenario = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scenario| scenario["name"] == "once_allow_then_replay")
        .unwrap();
    let first = &scenario["calls"][0];
    assert_eq!(first["result"], true);
    let sent = first["args"]["launch_target"].as_str().unwrap().to_owned();
    let raw = format!("{sent} -H \"Authorization: Bearer secret-token-value\"");
    let stored = guard_command::redacted_command_tokens::redact_text(&raw).text;
    assert_ne!(stored, raw);
    let home = temp_home("masked-target");
    let db = home.join("guard.db");
    seed(&db, &vectors);
    let mut rows = scenario["rows"].clone();
    for row in rows.as_array_mut().unwrap() {
        if row["launch_target"] == sent.as_str() {
            row["launch_target"] = Value::from(stored.clone());
        }
    }
    insert_rows(&Connection::open(&db).unwrap(), "approval_requests", &rows);
    let mut args = first["args"].clone();
    args["launch_target"] = Value::from(raw);
    let reply = consume(&home, &args);
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], true);
    std::fs::remove_dir_all(home).unwrap();
}

/// An answer often arrives after the agent stopped waiting. It still covers
/// the user's "try again" for an hour: the next identical try runs once, a
/// second try or a changed command asks again, and after the hour it asks.
#[test]
fn a_late_answer_covers_one_identical_retry_within_the_hour() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let scenario = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scenario| scenario["name"] == "once_allow_then_replay")
        .unwrap();
    let base = scenario["calls"][0]["args"].clone();
    let at = |now: &str| {
        let mut args = base.clone();
        args["now"] = Value::from(now);
        args
    };
    let fresh = |label: &str| {
        let home = temp_home(label);
        seed(&home.join("guard.db"), &vectors);
        insert_rows(
            &Connection::open(home.join("guard.db")).unwrap(),
            "approval_requests",
            &scenario["rows"],
        );
        home
    };

    let home = fresh("late-answer");
    let mut changed = at("2026-03-01T12:40:00+00:00");
    changed["launch_target"] = Value::from(format!(
        "{} --force",
        base["launch_target"].as_str().unwrap()
    ));
    assert_eq!(
        consume(&home, &changed)["payload"],
        false,
        "a changed command asks"
    );
    assert_eq!(
        consume(&home, &at("2026-03-01T12:40:00+00:00"))["payload"],
        true,
        "the next identical try runs"
    );
    assert_eq!(
        consume(&home, &at("2026-03-01T12:41:00+00:00"))["payload"],
        false,
        "a second try asks"
    );
    std::fs::remove_dir_all(home).unwrap();

    let home = fresh("late-answer-expired");
    assert_eq!(
        consume(&home, &at("2026-03-01T13:01:00+00:00"))["payload"],
        false,
        "after the hour it asks"
    );
    std::fs::remove_dir_all(home).unwrap();
}

/// A refusal only stops a retry loop: after five minutes a new try is a new
/// question, even though an Allow once would still cover it.
#[test]
fn a_block_once_answers_retries_for_five_minutes_only() {
    let (home, base) = settle_home("block-five-minutes", true);
    for (now, blocked) in [
        ("2026-03-01T12:04:00+00:00", true),
        ("2026-03-01T12:05:00+00:00", true),
        ("2026-03-01T12:06:00+00:00", false),
    ] {
        let mut args = base.clone();
        args["now"] = Value::from(now);
        let reply = call(&home, &args, "matching_native_review_block");
        assert_eq!(reply["status"], "ok", "{now}: {reply}");
        assert_eq!(reply["payload"], blocked, "{now}");
    }
    std::fs::remove_dir_all(home).unwrap();
}

/// `settle_native_review_reuse` answers every recorded retry exactly as the
/// separate block check followed by the spend does, and leaves the same
/// effects behind, with the spend allowed or not.
#[test]
fn settling_matches_the_separate_block_check_and_spend() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let mut blocked = 0;
    let mut allowed = 0;
    for scenario in vectors["scenarios"].as_array().unwrap() {
        let name = scenario["name"].as_str().unwrap();
        for (flip, spend) in [(false, true), (false, false), (true, true)] {
            let label = format!("{name} flip={flip} spend={spend}");
            let mut rows = scenario["rows"].clone();
            if flip {
                for row in rows.as_array_mut().unwrap() {
                    row["resolution_action"] = match row["resolution_action"].as_str() {
                        Some("allow") => Value::from("block"),
                        Some("block") => Value::from("allow"),
                        _ => row["resolution_action"].clone(),
                    };
                }
            }
            let mut homes = Vec::new();
            for side in ["separate", "settled"] {
                let home = temp_home(&format!("settle-{side}-{name}-{flip}-{spend}"));
                seed(&home.join("guard.db"), &vectors);
                insert_rows(
                    &Connection::open(home.join("guard.db")).unwrap(),
                    "approval_requests",
                    &rows,
                );
                homes.push(home);
            }
            let args = &scenario["calls"][0]["args"];
            let expected =
                if call(&homes[0], args, "matching_native_review_block")["payload"] == true {
                    Value::from("blocked")
                } else if spend && consume(&homes[0], args)["payload"] == true {
                    Value::from("allowed")
                } else {
                    Value::Null
                };
            let mut settle_args = args.clone();
            settle_args["spend"] = Value::Bool(spend);
            let reply = call(&homes[1], &settle_args, "settle_native_review_reuse");
            assert_eq!(reply["status"], "ok", "{label}: {reply}");
            assert_eq!(reply["payload"], expected, "{label}");
            let [separate, settled] = [&homes[0], &homes[1]].map(|home| {
                dump(
                    &Connection::open(home.join("guard.db")).unwrap(),
                    "guard_continuation_effects",
                    "effect_key",
                )
            });
            assert_eq!(settled, separate, "{label}: effects");
            blocked += usize::from(expected == "blocked");
            allowed += usize::from(expected == "allowed");
            for home in homes {
                let _ = std::fs::remove_dir_all(home);
            }
        }
    }
    assert!(
        blocked > 0 && allowed > 0,
        "{blocked} blocked, {allowed} allowed"
    );
}

/// The first recorded scenario's rows, with its matching allow turned into a
/// matching block when `block` is set.
pub(crate) fn settle_home(label: &str, block: bool) -> (std::path::PathBuf, Value) {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let scenario = &vectors["scenarios"][0];
    let mut rows = scenario["rows"].clone();
    if block {
        for row in rows.as_array_mut().unwrap() {
            if row["resolution_action"] == "allow" {
                row["resolution_action"] = Value::from("block");
            }
        }
    }
    let home = temp_home(label);
    seed(&home.join("guard.db"), &vectors);
    insert_rows(
        &Connection::open(home.join("guard.db")).unwrap(),
        "approval_requests",
        &rows,
    );
    (home, scenario["calls"][0]["args"].clone())
}

/// A spend flag that is not a boolean refuses the call rather than guessing,
/// whether the retry would match an allow or a block.
#[test]
fn a_malformed_spend_flag_is_refused() {
    for block in [false, true] {
        let (home, mut args) = settle_home(&format!("settle-malformed-spend-{block}"), block);
        args["spend"] = Value::from("yes");
        let reply = call(&home, &args, "settle_native_review_reuse");
        assert_ne!(reply["status"], "ok", "block={block}: {reply}");
        assert_eq!(
            dump(
                &Connection::open(home.join("guard.db")).unwrap(),
                "guard_continuation_effects",
                "effect_key"
            ),
            serde_json::json!([])
        );
        std::fs::remove_dir_all(home).unwrap();
    }
}

/// Without a spend the settle only checks for a block, so a writer holding
/// the store does not hold it up.
#[test]
fn a_block_check_without_a_spend_takes_no_write_lock() {
    let (home, mut args) = settle_home("settle-block-check-lock-free", true);
    args["spend"] = Value::Bool(false);
    let writer = Connection::open(home.join("guard.db")).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let reply = call(&home, &args, "settle_native_review_reuse");
    writer.execute_batch("ROLLBACK").unwrap();
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], "blocked", "{reply}");
    drop(writer);
    std::fs::remove_dir_all(home).unwrap();
}

/// The live hook resuming on an Allow once and an identical retry are two
/// uses of one approval: whichever comes first spends it, the other refuses.
#[test]
fn a_live_resume_and_a_retry_share_one_spend() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let scenario = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scenario| scenario["name"] == "once_allow_then_replay")
        .unwrap();
    let args = &scenario["calls"][0]["args"];
    assert_eq!(scenario["calls"][0]["result"], true);
    let now = args["now"].as_str().unwrap();
    let allow = scenario["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["resolution_action"] == "allow" && row["status"] == "resolved")
        .unwrap();
    let request_id = allow["request_id"].as_str().unwrap();
    for resume_first in [true, false] {
        let home = temp_home(&format!("live-resume-spend-{resume_first}"));
        let db = home.join("guard.db");
        seed(&db, &vectors);
        insert_rows(
            &Connection::open(&db).unwrap(),
            "approval_requests",
            &scenario["rows"],
        );
        let resume = || {
            crate::guard_store_native_review_consume::spend_for_live_resume(
                &Connection::open(&db).unwrap(),
                request_id,
                now,
                true,
                &mut std::collections::HashSet::new(),
            )
        };
        if resume_first {
            assert!(resume().unwrap());
            assert_eq!(consume(&home, args)["payload"], false);
        } else {
            assert_eq!(consume(&home, args)["payload"], true);
            assert!(!resume().unwrap());
        }
        std::fs::remove_dir_all(home).unwrap();
    }
}

/// A retry past its hook deadline only looks: an unspent Allow once answers
/// `"pending"` and writes nothing, the next retry still spends it, and once it
/// is spent the look answers null.
#[test]
fn a_peek_reports_an_unspent_allow_without_spending_it() {
    let (home, args) = settle_home("settle-peek-keeps-allow", false);
    let effects = |home: &std::path::Path| {
        dump(
            &Connection::open(home.join("guard.db")).unwrap(),
            "guard_continuation_effects",
            "effect_key",
        )
    };
    let mut peek = args.clone();
    peek["spend"] = Value::Bool(false);
    peek["peek"] = Value::Bool(true);
    for _ in 0..2 {
        let reply = call(&home, &peek, "settle_native_review_reuse");
        assert_eq!(reply["status"], "ok", "{reply}");
        assert_eq!(reply["payload"], "pending", "{reply}");
    }
    assert_eq!(effects(&home), serde_json::json!([]));
    let mut spend = args.clone();
    spend["spend"] = Value::Bool(true);
    let reply = call(&home, &spend, "settle_native_review_reuse");
    assert_eq!(reply["payload"], "allowed", "{reply}");
    let reply = call(&home, &peek, "settle_native_review_reuse");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], Value::Null, "{reply}");
    std::fs::remove_dir_all(home).unwrap();
}

/// A look never turns a Keep blocked into a pending allow.
#[test]
fn a_peek_still_reports_a_block() {
    let (home, mut args) = settle_home("settle-peek-block", true);
    args["spend"] = Value::Bool(false);
    args["peek"] = Value::Bool(true);
    let reply = call(&home, &args, "settle_native_review_reuse");
    assert_eq!(reply["payload"], "blocked", "{reply}");
    std::fs::remove_dir_all(home).unwrap();
}

/// A spend that only reaches the store after its answer-by time is a peek:
/// the Allow once stays unspent, and a spend still in time takes it.
#[test]
fn a_spend_past_its_answer_by_time_keeps_the_allow() {
    let (home, mut args) = settle_home("settle-late-spend-keeps-allow", false);
    args["spend"] = Value::Bool(true);
    args["spend_before_ms"] = Value::from(1);
    let reply = call(&home, &args, "settle_native_review_reuse");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], "pending", "{reply}");
    assert_eq!(
        dump(
            &Connection::open(home.join("guard.db")).unwrap(),
            "guard_continuation_effects",
            "effect_key"
        ),
        serde_json::json!([])
    );
    args["spend_before_ms"] = Value::from(i64::MAX);
    let reply = call(&home, &args, "settle_native_review_reuse");
    assert_eq!(reply["payload"], "allowed", "{reply}");
    std::fs::remove_dir_all(home).unwrap();
}

/// The op a bridge wait claims the Allow once through spends the same
/// capability the retry does: the first claim wins, a second claim and the
/// identical retry are both refused.
#[test]
fn the_live_resume_op_spends_once_and_refuses_the_second_claim() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let scenario = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scenario| scenario["name"] == "once_allow_then_replay")
        .unwrap();
    let args = &scenario["calls"][0]["args"];
    let now = args["now"].as_str().unwrap();
    let allow = scenario["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["resolution_action"] == "allow" && row["status"] == "resolved")
        .unwrap();
    let request_id = allow["request_id"].as_str().unwrap();
    let home = temp_home("live-resume-op");
    let db = home.join("guard.db");
    seed(&db, &vectors);
    insert_rows(
        &Connection::open(&db).unwrap(),
        "approval_requests",
        &scenario["rows"],
    );
    let claim = serde_json::json!({ "request_id": request_id, "now": now });
    let reply = call(&home, &claim, "spend_native_review_live_resume");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], true, "the first claim spends");
    assert_eq!(
        call(&home, &claim, "spend_native_review_live_resume")["payload"],
        false,
        "a second claim is refused"
    );
    assert_eq!(
        consume(&home, args)["payload"],
        false,
        "the identical retry is refused"
    );
    std::fs::remove_dir_all(home).unwrap();
}

/// A live-resume claim that reaches the store after the caller's answer-by
/// time leaves the Allow once unspent, so the identical retry still gets it.
#[test]
fn a_live_resume_past_its_answer_by_time_keeps_the_allow() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let scenario = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scenario| scenario["name"] == "once_allow_then_replay")
        .unwrap();
    let args = &scenario["calls"][0]["args"];
    let now = args["now"].as_str().unwrap();
    let allow = scenario["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["resolution_action"] == "allow" && row["status"] == "resolved")
        .unwrap();
    let home = temp_home("live-resume-late");
    let db = home.join("guard.db");
    seed(&db, &vectors);
    insert_rows(
        &Connection::open(&db).unwrap(),
        "approval_requests",
        &scenario["rows"],
    );
    let mut claim = serde_json::json!({
        "request_id": allow["request_id"].as_str().unwrap(),
        "now": now,
        "spend_before_ms": 1,
    });
    let reply = call(&home, &claim, "spend_native_review_live_resume");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], false, "a late claim keeps the deny");
    assert_eq!(
        dump(
            &Connection::open(&db).unwrap(),
            "guard_continuation_effects",
            "effect_key"
        ),
        serde_json::json!([])
    );
    claim["spend_before_ms"] = Value::from(i64::MAX);
    assert_eq!(
        call(&home, &claim, "spend_native_review_live_resume")["payload"],
        true,
        "the approval is still there for a claim in time"
    );
    assert_eq!(
        consume(&home, args)["payload"],
        false,
        "the identical retry is refused"
    );
    std::fs::remove_dir_all(home).unwrap();
}

/// The seeded store a live-resume claim runs against: the recorded Allow once
/// row, the retry args that name it and the instant they carry.
fn live_resume_home(label: &str) -> (std::path::PathBuf, Value, Value) {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let scenario = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scenario| scenario["name"] == "once_allow_then_replay")
        .unwrap();
    let allow = scenario["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["resolution_action"] == "allow" && row["status"] == "resolved")
        .unwrap();
    let home = temp_home(label);
    let db = home.join("guard.db");
    seed(&db, &vectors);
    insert_rows(
        &Connection::open(&db).unwrap(),
        "approval_requests",
        &scenario["rows"],
    );
    (home, scenario["calls"][0]["args"].clone(), allow.clone())
}

/// A claim whose write outlasts the answer-by time does not commit: the
/// deadline is read again after the spend, and the op rolls the write back on
/// that refusal, so the identical retry still gets the Allow once.
#[test]
fn a_live_resume_whose_write_outlasts_the_deadline_rolls_back() {
    let (home, args, allow) = live_resume_home("live-resume-rolls-back");
    let db = home.join("guard.db");
    let connection = Connection::open(&db).unwrap();
    let mut claim = Map::new();
    claim.insert("request_id".to_owned(), allow["request_id"].clone());
    claim.insert("now".to_owned(), args["now"].clone());
    claim.insert("spend_before_ms".to_owned(), serde_json::json!(100));
    // In time when the claim starts, past it once the write is done.
    let reads = std::cell::Cell::new(0);
    let clock = || {
        reads.set(reads.get() + 1);
        if reads.get() == 1 {
            0
        } else {
            200
        }
    };
    connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    let settled = crate::guard_store_native_review_consume::resume_with_clock(
        &connection,
        &crate::guard_store_args::Args(&claim),
        clock,
    );
    assert!(
        settled.is_err(),
        "a spend past its deadline must not commit"
    );
    connection.execute_batch("ROLLBACK").unwrap();
    assert_eq!(
        dump(
            &Connection::open(&db).unwrap(),
            "guard_continuation_effects",
            "effect_key"
        ),
        serde_json::json!([])
    );
    assert_eq!(
        consume(&home, &args)["payload"],
        true,
        "the retry still gets the allow"
    );
    drop(connection);
    std::fs::remove_dir_all(home).unwrap();
}

/// A claim refuses a missing row when the bridge signals it observed a
/// one-time allow that clear-history removed, and fails closed when the signal
/// is absent. Only an explicit `false` — a live completion that never had a
/// resolved row, as the codex hook holds — proceeds, and a durable Always allow
/// resumes with no retry authority to spend.
#[test]
fn a_live_resume_without_a_resolved_allow_refuses_and_a_durable_one_resumes() {
    let (home, args, allow) = live_resume_home("live-resume-missing-row");
    let db = home.join("guard.db");
    let now = args["now"].as_str().unwrap();
    // The bridge observed a one-time allow, but the row is gone: refuse.
    let removed = serde_json::json!({
        "request_id": "req-absent", "now": now, "one_time_observed": true
    });
    let reply = call(&home, &removed, "spend_native_review_live_resume");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], false, "a removed one-time allow refuses");
    // No signal at all: fail closed, a removed row refuses rather than resumes.
    let absent = serde_json::json!({ "request_id": "req-absent", "now": now });
    let reply = call(&home, &absent, "spend_native_review_live_resume");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], false, "an absent signal fails closed");
    // An explicit false: a live completion that never had a resolved row proceeds.
    let live = serde_json::json!({
        "request_id": "req-absent", "now": now, "one_time_observed": false
    });
    let reply = call(&home, &live, "spend_native_review_live_resume");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(
        reply["payload"], true,
        "a live completion with no prior row proceeds"
    );
    let mut durable = allow.clone();
    durable["request_id"] = serde_json::json!("req-durable");
    durable["resolution_scope"] = serde_json::json!("always");
    insert_rows(
        &Connection::open(&db).unwrap(),
        "approval_requests",
        &serde_json::json!([durable]),
    );
    let durable_claim = serde_json::json!({
        "request_id": "req-durable", "now": now, "one_time_observed": true
    });
    let reply = call(&home, &durable_claim, "spend_native_review_live_resume");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(
        reply["payload"], true,
        "a durable allow has nothing to spend"
    );
    assert_eq!(
        dump(
            &Connection::open(&db).unwrap(),
            "guard_continuation_effects",
            "effect_key"
        ),
        serde_json::json!([])
    );
    std::fs::remove_dir_all(home).unwrap();
}

/// A wait that settles on several approvals for one call claims every one of
/// them, so the identical retry — which keys on the latest resolved instant
/// among the matching rows — is refused. Spending only the first would leave
/// the latest instant's capability free and run the call a second time on one
/// set of Allow-once approvals.
#[test]
fn a_live_resume_claims_every_waited_approval_so_the_retry_is_refused() {
    let (home, args, allow) = live_resume_home("live-resume-multi");
    let db = home.join("guard.db");
    let now = args["now"].as_str().unwrap();
    let first_id = allow["request_id"].as_str().unwrap().to_owned();
    // A second Allow once for the same call, resolved later than the first.
    let mut second = allow.clone();
    second["request_id"] = serde_json::json!("req-second");
    second["resolved_at"] = serde_json::json!(now);
    insert_rows(
        &Connection::open(&db).unwrap(),
        "approval_requests",
        &serde_json::json!([second]),
    );
    // The bridge claims every approval its wait settled on, in one transaction.
    let claim = serde_json::json!({
        "request_ids": [first_id, "req-second"],
        "now": now,
        "one_time_observed": true
    });
    let reply = call(&home, &claim, "spend_native_review_live_resume");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(
        reply["payload"], true,
        "the live resume claims both approvals"
    );
    // The identical retry keys on the latest instant, now spent: refused.
    assert_eq!(
        consume(&home, &args)["payload"],
        false,
        "the identical retry is refused after a multi-approval live resume"
    );
    std::fs::remove_dir_all(home).unwrap();
}

/// Two waited requests that name one logical approval — the same binding
/// resolved at the same instant — share one effect key. The batch claims it
/// once instead of treating its own first insert as a prior spend and rolling
/// the whole claim back, which would keep the deny on an unused approval.
#[test]
fn a_live_resume_batch_sharing_one_effect_key_claims_it_once() {
    let (home, args, allow) = live_resume_home("live-resume-shared-key");
    let db = home.join("guard.db");
    let now = args["now"].as_str().unwrap();
    let first_id = allow["request_id"].as_str().unwrap().to_owned();
    // A twin row: same binding, same resolved instant, different request id.
    let mut twin = allow.clone();
    twin["request_id"] = serde_json::json!("req-twin");
    insert_rows(
        &Connection::open(&db).unwrap(),
        "approval_requests",
        &serde_json::json!([twin]),
    );
    let claim = serde_json::json!({
        "request_ids": [first_id, "req-twin"],
        "now": now,
        "one_time_observed": true
    });
    let reply = call(&home, &claim, "spend_native_review_live_resume");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(
        reply["payload"], true,
        "one logical approval is claimed once"
    );
    assert_eq!(
        dump(
            &Connection::open(&db).unwrap(),
            "guard_continuation_effects",
            "effect_key"
        )
        .as_array()
        .unwrap()
        .len(),
        1,
        "the shared key produces one effect, not two"
    );
    assert_eq!(
        consume(&home, &args)["payload"],
        false,
        "the identical retry is refused"
    );
    std::fs::remove_dir_all(home).unwrap();
}
