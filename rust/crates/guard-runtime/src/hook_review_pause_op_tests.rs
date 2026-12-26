use super::{cli, evaluate, render_response, Request};
use crate::guard_store_native_review_consume_tests::{call, settle_home};
use guard_command::hook_responses::Object;
use rusqlite::Connection;
use serde_json::{json, Value};

#[test]
fn packaged_delivery_matches_pause_precedence() {
    let contract: Value =
        serde_json::from_str(crate::hook_fail_closed_envelopes::ENVELOPES).unwrap();
    assert_eq!(contract["review_pause_delivery"], super::delivery_plan());
}

fn base_request() -> Request {
    Request {
        schema: "guard-hook-review-pause-request.v1".into(),
        request_id: "pause-1".into(),
        custom_blocked: false,
        policy_binding_valid: true,
        exact_command_blocked: false,
        saved_decision: false,
        custom_response: false,
        reuse: None,
        containment_receipt_only: false,
        package_response: false,
        retry_peek: false,
        include_reuse_fallback: false,
        pending_harness: None,
    }
}

fn action(request: Request) -> String {
    let value: Value = serde_json::from_slice(&evaluate(&request).unwrap()).unwrap();
    value["result"]["action"].as_str().unwrap().to_owned()
}

#[test]
fn standalone_pending_plan_preserves_saved_and_custom_precedence() {
    let mut actions = Vec::new();
    for saved in [false, true] {
        for custom in [false, true] {
            let request = json!({
                "schema": "guard-hook-review-pause-request.v1",
                "request_id": "pending-retry",
                "custom_blocked": false,
                "policy_binding_valid": true,
                "exact_command_blocked": false,
                "saved_decision": saved,
                "custom_response": custom,
                "reuse": "pending",
                "containment_receipt_only": false,
                "package_response": false,
                "retry_peek": true,
            });
            let output: Value =
                serde_json::from_slice(&cli(request.to_string().as_bytes()).unwrap()).unwrap();
            assert_eq!(output["result"]["request_id"], "pending-retry");
            assert!(output["result"].get("response").is_none());
            let mut rendered = request;
            rendered["pending_harness"] = json!("pi");
            let with_deny: Value =
                serde_json::from_slice(&cli(rendered.to_string().as_bytes()).unwrap()).unwrap();
            assert_eq!(with_deny["result"]["action"], output["result"]["action"]);
            if saved || custom {
                assert!(with_deny["result"].get("response").is_none());
            } else {
                assert_eq!(
                    with_deny["result"]["response"],
                    json!(
                        guard_command::hook_responses::fail_closed::kept_for_retry("pi").unwrap()
                    )
                );
            }
            rendered["reuse"] = json!("allowed");
            assert!(cli(rendered.to_string().as_bytes()).is_err());
            actions.push(output["result"]["action"].clone());
        }
    }
    assert_eq!(
        json!(actions),
        json!([
            "reuse",
            "custom_response",
            "saved_decision",
            "saved_decision"
        ])
    );
}

#[test]
fn blocks_and_binding_failures_precede_every_later_disposition() {
    let mut req = base_request();
    req.custom_blocked = true;
    req.policy_binding_valid = false;
    req.exact_command_blocked = true;
    req.saved_decision = true;
    req.package_response = true;
    assert_eq!(action(req), "custom_block");

    let mut req = base_request();
    req.policy_binding_valid = false;
    req.saved_decision = true;
    assert_eq!(action(req), "policy_binding");
}

#[test]
fn a_store_peek_can_choose_the_pause_without_spending_or_taking_the_write_lock() {
    for (block, saved, action) in [
        (false, false, "reuse"),
        (false, true, "saved_decision"),
        (true, false, "reuse"),
    ] {
        let (home, mut args) = settle_home(&format!("combined-review-plan-{block}-{saved}"), block);
        args["spend"] = json!(false);
        args["peek"] = json!(true);
        let reuse = if block { "blocked" } else { "pending" };
        let ordinary = call(&home, &args, "settle_native_review_reuse");
        assert_eq!(ordinary["payload"], reuse, "{ordinary}");
        args["pause_plan"] = json!({
            "saved_decision": saved,
            "custom_response": false,
            "containment_receipt_only": false,
            "package_response": false,
        });
        let effect = |args: &Value| {
            call(
                &home,
                &json!({"action": "reuse", "method": "settle_native_review_reuse", "args": args}),
                "hook_review_pause_effect",
            )
        };
        let writer = Connection::open(home.join("guard.db")).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let reply = effect(&args);
        assert_eq!(reply["status"], "ok", "{reply}");
        assert_eq!(
            reply["payload"],
            json!({"reuse": reuse, "action": action, "without_reuse": (!saved).then_some("queue")})
        );
        args["include_terminal_reuse"] = json!(true);
        let advertised = effect(&args);
        assert_eq!(advertised["status"], "ok", "{advertised}");
        let mut expected = reply["payload"].clone();
        expected["terminal_reuse"] = json!(true);
        assert_eq!(advertised["payload"], expected);
        args["select_expired_retry"] = json!(true);
        let expired = effect(&args);
        assert_eq!(expired["status"], "ok", "{expired}");
        assert_eq!(
            expired["payload"],
            json!({
                "action": if block { "expired" } else { action },
                "reuse": (!block && !saved).then_some("pending"),
                "response": null,
            })
        );
        args["render_expired_retry"] = json!(true);
        let rendered = effect(&args);
        assert_eq!(rendered["status"], "ok", "{rendered}");
        if block || saved {
            assert_eq!(rendered["payload"], expired["payload"]);
        } else {
            let deny = &rendered["payload"]["response"];
            assert_eq!(deny["policy_action"], "block");
            assert_eq!(deny["reason_code"], "native_review_approval_kept_for_retry");
            assert_eq!(effect(&args)["payload"], rendered["payload"]);
        }
        args.as_object_mut().unwrap().remove("render_expired_retry");
        args["terminal_selection"] = json!({"terminal_review": {}});
        let invalid = effect(&args);
        assert_eq!(invalid["status"], "error", "{invalid}");
        args.as_object_mut().unwrap().remove("terminal_selection");
        let mut plan_missing = args.clone();
        plan_missing.as_object_mut().unwrap().remove("pause_plan");
        let invalid = effect(&plan_missing);
        assert_eq!(invalid["status"], "error", "{invalid}");
        args.as_object_mut().unwrap().remove("select_expired_retry");
        args["select_without_spend"] = json!(true);
        let selected = effect(&args);
        assert_eq!(selected["status"], "ok", "{selected}");
        let selected_action = if saved {
            "saved_decision"
        } else if block {
            "reuse"
        } else {
            "queue"
        };
        assert_eq!(
            selected["payload"],
            json!({
                "reuse": block.then_some("blocked"),
                "action": selected_action,
                "without_reuse": (selected_action == "reuse").then_some("queue"),
                "selected_without_spend": true,
            })
        );
        args["terminal_selection"] = json!({"terminal_review": {}});
        let invalid = effect(&args);
        assert_eq!(invalid["status"], "error", "{invalid}");
        assert_eq!(
            invalid["payload"]["message"],
            "native_review_reuse_completion_invalid"
        );
        args.as_object_mut().unwrap().remove("terminal_selection");
        writer.execute_batch("ROLLBACK").unwrap();
        drop(writer);

        args["spend"] = json!(true);
        let invalid = effect(&args);
        assert_eq!(invalid["status"], "error", "{invalid}");
        assert_eq!(
            invalid["payload"]["message"],
            "native_hook_review_pause_plan_invalid"
        );
        args.as_object_mut().unwrap().remove("pause_plan");
        let final_reply = call(&home, &args, "settle_native_review_reuse");
        assert_eq!(
            final_reply["payload"],
            if block { "blocked" } else { "allowed" }
        );
        std::fs::remove_dir_all(home).unwrap();
    }
}

#[test]
fn exact_saved_custom_reuse_containment_package_queue_order_is_stable() {
    let mut req = base_request();
    req.exact_command_blocked = true;
    req.saved_decision = true;
    req.custom_response = true;
    req.reuse = Some("allowed".into());
    req.containment_receipt_only = true;
    req.package_response = true;
    assert_eq!(action(req), "exact_command_block");

    let mut req = base_request();
    req.saved_decision = true;
    req.custom_response = true;
    req.reuse = Some("allowed".into());
    assert_eq!(action(req), "saved_decision");

    let mut req = base_request();
    req.custom_response = true;
    req.reuse = Some("blocked".into());
    assert_eq!(action(req), "custom_response");

    let mut req = base_request();
    req.reuse = Some("pending".into());
    req.package_response = true;
    assert_eq!(action(req), "reuse");

    let mut req = base_request();
    req.containment_receipt_only = true;
    req.package_response = true;
    assert_eq!(action(req), "containment");

    let mut req = base_request();
    req.package_response = true;
    assert_eq!(action(req), "package_response");
}

#[test]
fn malformed_reuse_is_rejected_fail_closed() {
    let mut req = base_request();
    req.reuse = Some("allow".into());
    assert_eq!(
        evaluate(&req).unwrap_err(),
        "hook_review_pause_payload_invalid"
    );
}

#[test]
fn reuse_plan_carries_its_other_disposition_only_when_requested() {
    let mut request = base_request();
    request.reuse = Some("pending".into());
    request.containment_receipt_only = true;
    request.package_response = true;
    let legacy: Value = serde_json::from_slice(&evaluate(&request).unwrap()).unwrap();
    assert_eq!(legacy["result"]["action"], "reuse");
    assert!(legacy["result"].get("without_reuse").is_none());

    request.include_reuse_fallback = true;
    let modern: Value = serde_json::from_slice(&evaluate(&request).unwrap()).unwrap();
    assert_eq!(modern["result"]["action"], "reuse");
    assert_eq!(modern["result"]["without_reuse"], "containment");

    request.saved_decision = true;
    let saved: Value = serde_json::from_slice(&evaluate(&request).unwrap()).unwrap();
    assert_eq!(saved["result"]["action"], "saved_decision");
    assert!(saved["result"].get("without_reuse").is_none());
}

#[test]
fn selected_pause_response_uses_the_canonical_pretool_shape() {
    let verdict: Object = serde_json::from_value(serde_json::json!({
        "decision": "allow",
        "minimum_action": "allow",
        "policy_action": "allow",
        "reason_code": "saved_exact_action_allow"
    }))
    .unwrap();
    let response = render_response("pi", &verdict, "accepted");
    assert_eq!(response["decision"], "allow");
    assert_eq!(response["approval_reuse_status"], "accepted");
}
