//! `refund_native_review_reuse`: the direct lane takes back an Allow once it
//! spent on an answer that never reached the hook, so the daemon's settle of
//! the same retry still finds the approval instead of asking again.

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::guard_store_cmd_vectors_tests::dump;
use crate::guard_store_native_review_consume_tests::{call, settle_home};

const SETTLE: &str = "settle_native_review_reuse";
const REFUND: &str = "refund_native_review_reuse";

fn effects(home: &std::path::Path) -> Value {
    dump(
        &Connection::open(home.join("guard.db")).unwrap(),
        "guard_continuation_effects",
        "effect_key",
    )
}

/// A refunded spend leaves the approval for the next settle, which spends it.
#[test]
fn a_refunded_spend_answers_the_next_settle() {
    let (home, args) = settle_home("refund-then-settle", false);
    let mut spend = args.clone();
    spend["spend"] = Value::Bool(true);
    assert_eq!(call(&home, &spend, SETTLE)["payload"], "allowed");
    let reply = call(&home, &args, REFUND);
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], true, "{reply}");
    assert_eq!(effects(&home), json!([]));
    // The daemon's settle of the same retry, a moment later, spends it.
    let mut later = spend.clone();
    later["now"] = json!("2026-03-01T12:01:01+00:00");
    assert_eq!(call(&home, &later, SETTLE)["payload"], "allowed");
    // Spent again, so a further retry finds nothing.
    assert_eq!(call(&home, &later, SETTLE)["payload"], Value::Null);
    std::fs::remove_dir_all(home).unwrap();
}

/// A refund takes back only the spend made at its own instant: a spend made
/// by another caller at another time stays spent.
#[test]
fn a_refund_never_takes_back_another_callers_spend() {
    let (home, args) = settle_home("refund-other-spend", false);
    let mut spend = args.clone();
    spend["spend"] = Value::Bool(true);
    assert_eq!(call(&home, &spend, SETTLE)["payload"], "allowed");
    let mut other = args.clone();
    other["now"] = json!("2026-03-01T12:01:30+00:00");
    let reply = call(&home, &other, REFUND);
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], false, "{reply}");
    assert_eq!(effects(&home).as_array().unwrap().len(), 1);
    assert_eq!(call(&home, &other, SETTLE)["payload"], Value::Null);
    std::fs::remove_dir_all(home).unwrap();
}

/// Nothing was spent, or the decision is a Keep blocked: a refund writes
/// nothing and the block still answers.
#[test]
fn a_refund_without_a_spend_writes_nothing() {
    for block in [false, true] {
        let (home, args) = settle_home(&format!("refund-nothing-{block}"), block);
        let reply = call(&home, &args, REFUND);
        assert_eq!(reply["status"], "ok", "{reply}");
        assert_eq!(reply["payload"], false, "{reply}");
        assert_eq!(effects(&home), json!([]));
        if block {
            let mut check = args.clone();
            check["spend"] = Value::Bool(false);
            assert_eq!(call(&home, &check, SETTLE)["payload"], "blocked");
        }
        std::fs::remove_dir_all(home).unwrap();
    }
}
