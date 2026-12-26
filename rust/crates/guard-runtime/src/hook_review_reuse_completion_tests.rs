use super::{complete_selection, complete_with_clock, METHOD};
use crate::guard_store_args::Args;
use crate::guard_store_native_review_consume::unix_millis;
use crate::guard_store_native_review_consume_tests::{call, settle_home};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::path::Path;

fn review_args(mut args: Value) -> Value {
    args["spend"] = json!(true);
    args["terminal_review"] = json!({
        "verdict": {"decision": "deny", "policy_action": "review"},
        "payload": {"tool_name": "Bash", "tool_use_id": "terminal-reuse-fixture"},
        "relay_launch": null,
    });
    args
}

fn complete(home: &Path, args: &Value) -> Value {
    let reply = call(
        home,
        &json!({"action": "reuse", "method": METHOD, "args": args}),
        "hook_review_pause_effect",
    );
    assert_eq!(reply["status"], "ok", "{reply}");
    reply["payload"].clone()
}

fn witness_count(home: &Path) -> i64 {
    Connection::open(home.join("guard.db"))
        .unwrap()
        .query_row(
            "select count(*) from guard_continuation_effects where event_name = 'native-review.call-admitted'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn pause_plan(saved_decision: bool) -> Value {
    json!({
        "saved_decision": saved_decision,
        "custom_response": false,
        "containment_receipt_only": false,
        "package_response": false,
    })
}

#[test]
fn selection_preserves_precedence_and_spends_only_the_selected_allow() {
    let (home, args) = settle_home("select-terminal-review", false);
    let mut args = review_args(args);
    args["spend"] = json!(false);
    args["peek"] = json!(true);
    let review = args
        .as_object_mut()
        .unwrap()
        .remove("terminal_review")
        .unwrap();
    args["terminal_selection"] = json!({"terminal_review": review});
    args["pause_plan"] = pause_plan(true);
    let select = |args: &Value| {
        let reply = call(
            &home,
            &json!({"action": "reuse", "method": "settle_native_review_reuse", "args": args}),
            "hook_review_pause_effect",
        );
        assert_eq!(reply["status"], "ok", "{reply}");
        reply["payload"].clone()
    };

    assert_eq!(
        select(&args),
        json!({"action": "saved_decision", "reuse": null, "response": null})
    );
    assert_eq!(witness_count(&home), 0);

    args["pause_plan"]["saved_decision"] = json!(false);
    args["terminal_selection"]["spend_before_ms"] = json!(0);
    assert_eq!(select(&args)["action"], "expired");
    assert_eq!(witness_count(&home), 0);

    args["terminal_selection"]
        .as_object_mut()
        .unwrap()
        .remove("spend_before_ms");
    let selected = select(&args);
    assert_eq!(selected["action"], "reuse");
    assert_eq!(selected["reuse"], "allowed");
    assert_eq!(selected["response"]["approval_reuse_status"], "accepted");
    assert_eq!(witness_count(&home), 1);

    let writer = Connection::open(home.join("guard.db")).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(
        select(&args),
        json!({"action": "queue", "reuse": null, "response": null})
    );
    args["pause_plan"]["containment_receipt_only"] = json!(true);
    assert_eq!(
        select(&args),
        json!({"action": "containment", "reuse": null, "response": null})
    );
    args["terminal_selection"]["render_containment"] = json!(true);
    let receipt = select(&args);
    assert_eq!(receipt["action"], "containment");
    assert_eq!(receipt["response"]["policy_action"], "review");
    assert!(receipt["reuse"].is_null());
    // Simulate another retry spending the approval between lookup and lock.
    let selected = super::selection_args(args.as_object().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        complete_selection(&writer, home.to_str().unwrap(), &Args(&selected)).unwrap(),
        receipt
    );
    writer.execute_batch("ROLLBACK").unwrap();
    drop(writer);
    assert_eq!(witness_count(&home), 1);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_late_selection_dispatch_keeps_a_pending_allow_unspent() {
    let (home, args) = settle_home("late-selection-dispatch", false);
    let mut args = review_args(args);
    args["pause_plan"] = pause_plan(false);

    let select = |args: &Value| {
        let connection = Connection::open(home.join("guard.db")).unwrap();
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        let answer = complete_selection(
            &connection,
            home.to_str().unwrap(),
            &Args(args.as_object().unwrap()),
        )
        .unwrap();
        connection.execute_batch("COMMIT").unwrap();
        answer
    };

    // The preflight found this approval, but dispatch entered after its deadline.
    args["spend_before_ms"] = json!(0);
    assert_eq!(
        select(&args),
        json!({"action": "reuse", "reuse": "pending", "response": null})
    );
    args["render_expired_retry"] = json!(true);
    assert_eq!(select(&args)["response"]["policy_action"], "block");
    assert_eq!(witness_count(&home), 0);

    args.as_object_mut().unwrap().remove("spend_before_ms");
    assert_eq!(select(&args)["reuse"], "allowed");
    assert_eq!(witness_count(&home), 1);
    args["spend_before_ms"] = json!(0);
    assert_eq!(
        select(&args),
        json!({"action": "expired", "reuse": null, "response": null})
    );
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn terminal_reuse_spends_and_records_one_witness_for_an_allow() {
    let (home, args) = settle_home("terminal-review-allow", false);
    let args = review_args(args);
    let allowed = complete(&home, &args);
    assert_eq!(allowed["reuse"], "allowed");
    assert_eq!(allowed["response"]["approval_reuse_status"], "accepted");
    assert_eq!(witness_count(&home), 1);
    assert_eq!(
        complete(&home, &args),
        json!({"reuse": null, "response": null})
    );
    assert_eq!(witness_count(&home), 1);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn terminal_reuse_renders_a_block_without_an_admission() {
    let (home, args) = settle_home("terminal-review-block", true);
    let blocked = complete(&home, &review_args(args));
    assert_eq!(blocked["reuse"], "blocked");
    assert_eq!(blocked["response"]["approval_reuse_status"], "blocked");
    assert_eq!(witness_count(&home), 0);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn terminal_reuse_rolls_back_the_witness_and_spend_when_it_finishes_late() {
    let (home, args) = settle_home("terminal-review-late", false);
    let mut args = review_args(args);
    let deadline = unix_millis() + 60_000;
    args["spend_before_ms"] = json!(deadline);
    args["render_expired_retry"] = json!(true);
    let connection = Connection::open(home.join("guard.db")).unwrap();
    connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    let late = complete_with_clock(
        &connection,
        home.to_str().unwrap(),
        &Args(args.as_object().unwrap()),
        || deadline + 1,
    )
    .unwrap();
    connection.execute_batch("COMMIT").unwrap();
    drop(connection);
    assert_eq!(late["reuse"], "pending");
    assert_eq!(late["response"]["policy_action"], "block");
    assert_eq!(
        late["response"]["reason_code"],
        "native_review_approval_kept_for_retry"
    );
    assert_eq!(witness_count(&home), 0);
    args.as_object_mut().unwrap().remove("spend_before_ms");
    assert_eq!(complete(&home, &args)["reuse"], "allowed");
    assert_eq!(witness_count(&home), 1);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_witness_failure_retains_the_settled_verdict() {
    let (home, args) = settle_home("terminal-review-witness-error", false);
    let connection = Connection::open(home.join("guard.db")).unwrap();
    connection
        .execute_batch(
            "create trigger test_witness_error before insert on guard_continuation_effects \
         when new.event_name = 'native-review.call-admitted' \
         begin select raise(fail, 'fixture witness failure'); end;",
        )
        .unwrap();
    drop(connection);
    let args = review_args(args);
    let allowed = complete(&home, &args);
    assert_eq!(allowed["response"]["approval_reuse_status"], "accepted");
    assert_eq!(witness_count(&home), 0);
    assert_eq!(complete(&home, &args)["reuse"], Value::Null);
    std::fs::remove_dir_all(home).unwrap();
}
