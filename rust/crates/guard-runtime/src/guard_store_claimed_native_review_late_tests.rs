//! A claiming retry that reaches the store after its answer-by time.

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::guard_store_cmd_vectors_tests::dump;
use crate::guard_store_native_review_consume_tests::{call, settle_home};

fn effects(home: &std::path::Path) -> Value {
    dump(
        &Connection::open(home.join("guard.db")).unwrap(),
        "guard_continuation_effects",
        "effect_key",
    )
}

#[test]
fn claimed_selection_respects_precedence_deadlines_and_missing_claims() {
    for blocked in [false, true] {
        let (home, mut args) = settle_home(&format!("claimed-selection-{blocked}"), blocked);
        args["claimed_saved_allow_hash"] = json!("not-the-reviewed-hash");
        args["pause_plan"] = json!({
            "saved_decision": true,
            "custom_response": true,
            "containment_receipt_only": true,
            "package_response": true,
        });
        let select = |args: &Value| call(&home, args, "select_claimed_native_review");
        args["claim_saved_approval"] = json!(false);
        assert_eq!(select(&args)["payload"]["action"], "saved_decision");
        args["claim_saved_approval"] = json!(true);
        assert_eq!(select(&args)["payload"]["action"], "saved_decision");
        args["pause_plan"]["saved_decision"] = json!(false);
        assert_eq!(select(&args)["payload"]["action"], "custom_response");
        args["pause_plan"]["custom_response"] = json!(false);
        let reply = select(&args);
        assert_eq!(
            reply["payload"]["action"],
            if blocked { "reuse" } else { "containment" },
            "{reply}"
        );
        args["spend_before_ms"] = json!(1);
        let late = select(&args);
        assert_eq!(
            late["payload"]["reuse"],
            json!(blocked.then_some("blocked")),
            "{late}"
        );
        assert_eq!(effects(&home), json!([]));
        std::fs::remove_dir_all(home).unwrap();
    }
}

#[test]
fn a_claimed_pause_plan_preserves_blocks_and_cannot_spend_an_approval() {
    for blocked in [false, true] {
        let (home, mut args) = settle_home(&format!("claimed-pause-plan-{blocked}"), blocked);
        args["claimed_saved_allow_hash"] = json!("not-the-reviewed-hash");
        args["claim_saved_approval"] = json!(false);
        args["pause_plan"] = json!({
            "saved_decision": false,
            "custom_response": false,
            "containment_receipt_only": false,
            "package_response": false,
        });
        let preview = call(&home, &args, "settle_claimed_native_review");
        let reuse = blocked.then_some("blocked");
        assert_eq!(preview["status"], "ok", "{preview}");
        assert_eq!(
            preview["payload"],
            json!({
                "action": if blocked { "reuse" } else { "queue" },
                "without_reuse": blocked.then_some("queue"),
                "reuse": reuse,
            })
        );
        args["claim_saved_approval"] = json!(true);
        let invalid = call(&home, &args, "settle_claimed_native_review");
        assert_eq!(
            invalid["payload"]["message"],
            "native_hook_review_pause_plan_invalid"
        );
        assert_eq!(effects(&home), json!([]));
        args.as_object_mut().unwrap().remove("pause_plan");
        let retry = call(&home, &args, "settle_claimed_native_review");
        assert_eq!(
            retry["payload"],
            if blocked { "blocked" } else { "allowed" }
        );
        std::fs::remove_dir_all(home).unwrap();
    }
}

/// The harness has stopped waiting for a late claiming retry, so the Allow
/// once behind it stays for the next retry, which takes it in time.
#[test]
fn a_late_claim_keeps_the_approve_once_behind_it() {
    let (home, mut args) = settle_home("claimed-late-keeps-allow", false);
    args["claim_saved_approval"] = Value::Bool(true);
    args["claimed_saved_allow_hash"] = Value::from("not-the-reviewed-hash");
    args["claimed_approval_request_id"] = Value::Null;
    args["spend_before_ms"] = Value::from(1);
    let reply = call(&home, &args, "settle_claimed_native_review");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], "pending", "{reply}");
    assert_eq!(effects(&home), serde_json::json!([]));
    args["spend_before_ms"] = Value::from(i64::MAX);
    let reply = call(&home, &args, "settle_claimed_native_review");
    assert_eq!(reply["payload"], "allowed", "{reply}");
    let reply = call(&home, &args, "settle_claimed_native_review");
    assert_eq!(reply["payload"], Value::Null, "{reply}");
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_final_spend_requires_an_accepted_response_and_authority_to_claim() {
    let (home, mut args) = settle_home("claimed-final-review", false);
    args["claim_saved_approval"] = json!(true);
    args["claimed_saved_allow_hash"] = json!("not-the-reviewed-hash");
    args["claimed_approval_request_id"] = Value::Null;
    args["spend_before_ms"] = json!(i64::MAX);
    for evidence in [
        json!({}),
        json!({"approval_reuse_status": null}),
        json!({"approval_reuse_status": true}),
        json!({"approval_reuse_status": "blocked"}),
    ] {
        args["final_review"] = evidence;
        assert_eq!(
            call(&home, &args, "finish_claimed_native_review")["payload"],
            "unchanged"
        );
    }
    args["final_review"] = json!({"approval_reuse_status": "accepted"});
    args["claim_saved_approval"] = json!(false);
    assert_eq!(
        call(&home, &args, "finish_claimed_native_review")["payload"],
        "unchanged"
    );
    assert_eq!(effects(&home), json!([]));
    args["claim_saved_approval"] = json!(true);
    args["spend_before_ms"] = json!(1);
    assert_eq!(
        call(&home, &args, "finish_claimed_native_review")["payload"],
        "pending"
    );
    args["render_expired_retry"] = json!(true);
    let reply = call(&home, &args, "finish_claimed_native_review");
    assert_eq!(reply["payload"]["policy_action"], "block");
    assert_eq!(
        reply["payload"]["reason_code"],
        "native_review_approval_kept_for_retry"
    );
    assert_eq!(effects(&home), json!([]));
    args["spend_before_ms"] = json!(i64::MAX);
    assert_eq!(
        call(&home, &args, "finish_claimed_native_review")["payload"],
        "allowed"
    );
    assert_eq!(
        call(&home, &args, "finish_claimed_native_review")["payload"],
        Value::Null
    );
}

/// Lateness never turns a Keep blocked into a pending allow.
#[test]
fn a_late_claim_still_reports_a_block() {
    let (home, mut args) = settle_home("claimed-late-block", true);
    args["claim_saved_approval"] = Value::Bool(true);
    args["claimed_saved_allow_hash"] = Value::from("not-the-reviewed-hash");
    args["spend_before_ms"] = Value::from(1);
    let reply = call(&home, &args, "settle_claimed_native_review");
    assert_eq!(reply["payload"], "blocked", "{reply}");
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_claimed_payload_uses_the_native_payload_facts_owner() {
    let (home, mut args) = settle_home("claimed-payload-facts", false);
    Connection::open(home.join("guard.db"))
        .unwrap()
        .execute(
            "update approval_requests set artifact_id = 'claude-code:native-pretool:Bash' where request_id = 'r1'",
            [],
        )
        .unwrap();
    let identity = args["artifact_hash"].clone();
    let args_object = args.as_object_mut().unwrap();
    args_object.remove("artifact_hash");
    args_object.remove("artifact_id");
    args_object.remove("artifact_name");
    args_object.remove("launch_target");
    args["claimed_saved_allow_hash"] = identity.clone();
    args["identity"] = identity;
    args["payload"] = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "cat .env"}
    });
    args["claim_saved_approval"] = Value::Bool(true);
    args["spend_before_ms"] = Value::from(i64::MAX);
    let reply = call(&home, &args, "settle_claimed_native_review");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(reply["payload"], "allowed", "{reply}");
    std::fs::remove_dir_all(home).unwrap();
}
