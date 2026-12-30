use super::*;

#[test]
fn exact_lookup_cannot_drop_its_command_or_repeat() {
    let plan = exact_delivery();
    assert_eq!(plan["required"][0][1], true);
    assert_eq!(
        plan["terminal"][1][1][0][0],
        "native_command_facts_unavailable"
    );
    assert_eq!(plan["terminal"][0][1][0][0], "continue");
    assert_eq!(plan["terminal"][1][1][1][1], "block");
    assert_eq!(plan["fields"]["needs_lookup"], false);
    assert_eq!(plan["optional"]["completion"], json!(["lookup"]));
}

#[test]
fn legacy_expiry_keeps_only_the_completed_watch_route() {
    let plan = delivery_plan();
    assert_eq!(
        plan["expired"],
        json!([
            "$recording",
            [true],
            [
                "recording_only_response",
                [true],
                ["local_cli_rule_blocked", [true], "", "rendered"],
                ""
            ],
            ""
        ])
    );
    let sink = json!({"containment_route": "sink"});
    let check = route(&sink, false, true);
    let lookup = &plan["handoffs"][check];
    assert_eq!(lookup["call"], "exact");
    assert_eq!(
        lookup["finish"],
        json!([["outage", "exact"], ["failed", "failed"]])
    );
    assert_eq!(plan["settlement"]["exact"], json!({"source":"callback"}));
    assert_eq!(plan["settlement"]["failed"]["failure"], "exact");
    assert_eq!(plan["settlement"]["outage"]["failure"], "outage");
    let denied = json!({"containment_route": "sink", "local_cli_rule_blocked": true});
    assert_eq!(
        plan["handoffs"][route(&denied, false, true)]["finish"],
        json!([["custom_block"]])
    );
}

#[test]
fn legacy_counters_share_resident_epoch_and_regression_rules() {
    let before = json!({"epoch":"a","totals":{"pages":1,"records":2,"failures":1}});
    let mut after = json!({"epoch":"a","totals":{"pages":2,"records":5,"failures":1}});
    let project = |current: &Value| {
        legacy(
            json!({"evidence_cursor":{"previous":before,"current":current}})
                .to_string()
                .as_bytes(),
        )
    };
    assert_eq!(
        project(&after).unwrap(),
        json!({
            "cursor":after,"quiesced":null,"delta":{"pages":1,"records":3,"failures":0}
        })
    );
    assert_eq!(project(&before).unwrap()["delta"]["records"], 0);
    after["totals"]["failures"] = json!(0);
    assert!(project(&after).is_err());
    after["epoch"] = json!("b");
    assert_eq!(project(&after).unwrap()["delta"], after["totals"]);
    for bad in [json!(-1), json!(true), Value::Null, json!(1e30)] {
        after["totals"]["records"] = bad;
        assert!(project(&after).is_err());
    }
    assert!(legacy(br#"{"evidence_cursor":{},"queue_harness":"test"}"#).is_err());
}

#[test]
fn queue_delivery_is_opt_in_and_bound_to_the_answering_harness() {
    let body = br#""harness":"caller","raw_payload":{"queue_delivery":true}}"#;
    let client = prepare(&[PREFIX, MARKER, QUEUE_MARKER, body].concat())
        .unwrap()
        .unwrap();
    assert_eq!(client.payload, [PREFIX, body].concat());
    let old = prepare(&[PREFIX, MARKER, body].concat()).unwrap().unwrap();
    for (harness, channel) in [
        (" Claude_Code ", "notice"),
        ("CODEX", "live_wait"),
        ("pi", "ordinary"),
    ] {
        let reply = json!({"schema":"guard-hook-edge-result.v2","event_name":"PreToolUse",
            "requires_approval":true, "harness":harness})
        .to_string()
        .into_bytes();
        let current = crate::strict_json_value(&client.project(reply.clone()).unwrap()).unwrap();
        let previous = crate::strict_json_value(&old.project(reply).unwrap()).unwrap();
        assert!(previous.get("queue_delivery").is_none());
        let helper = legacy(json!({"queue_harness":harness}).to_string().as_bytes()).unwrap();
        assert_eq!(current["queue_delivery"], helper);
        assert_eq!(helper["channel"], channel);
        assert_eq!(helper["harness"], harness);
    }
    assert!(legacy(br#"{"queue_harness":"pi","channel":"live_wait"}"#).is_err());
}

#[test]
fn completion_fields_cannot_replace_the_decision_or_approval_link() {
    let fields = |stamp: Value| {
        let bytes = serde_json::to_vec(&json!({"completion_fields": stamp})).unwrap();
        legacy(&bytes).map(|answer| answer["fields"].clone())
    };
    assert_eq!(
        fields(
            json!({"kind":"queued_review","setup_reason":"Set up the tool.",
            "approval_url":"ignored","decision":"allow"})
        )
        .unwrap(),
        json!({"reason":"Set up the tool."})
    );
    assert_eq!(
        fields(json!({"kind":"queued_review","setup_reason":false})).unwrap(),
        json!({})
    );
    assert_eq!(
        fields(json!({"kind":"transition","transition":{
            "observation":{"request_id":"request"},"decision":"allow"}}))
        .unwrap(),
        json!({"guard_transition_observation":{"request_id":"request"}})
    );
    assert_eq!(
        fields(json!({"kind":"transition","transition":{"observation":null}})).unwrap(),
        json!({})
    );
    assert!(fields(json!({"kind":"unknown"})).is_err());
}

#[test]
fn handoff_preserves_legacy_bytes_and_binds_the_workspace() {
    let body = br#""source":{"cwd":"/work"},"raw_payload":{"worker_handoff":true}}"#;
    let original = [PREFIX, body].concat();
    assert!(prepare(&original).unwrap().is_none());
    let plan = prepare(&[PREFIX, MARKER, body].concat()).unwrap().unwrap();
    assert_eq!(plan.payload, original);
    let reply = br#"{"schema":"guard-hook-edge-result.v2","event_name":"PreToolUse","containment_route":"sink"}"#;
    let answer = plan.project(reply.to_vec()).unwrap();
    let projected = crate::strict_json_value(&answer).unwrap();
    assert_eq!(projected["worker_handoff"], "exact_then_outage");
    assert!(plan.project(answer).is_err());
    let refusal = br#"{"error":"native_policy_snapshot_not_current"}"#;
    assert_eq!(plan.project(refusal.to_vec()).unwrap(), refusal);
}

#[test]
fn custom_and_watch_precede_approval_and_exact_review() {
    let mut edge = json!({"local_cli_rule_blocked":true, "recording_only_response":true,
        "requires_approval":true,"containment_route":"sink","exact_command_block":true});
    assert_eq!(route(&edge, false, true), "custom_block");
    edge["local_cli_rule_blocked"] = json!(false);
    assert_eq!(route(&edge, false, true), "rendered");
    edge["recording_only_response"] = json!(false);
    assert_eq!(route(&edge, false, true), "approval");
    edge["requires_approval"] = json!(false);
    assert_eq!(route(&edge, true, true), "outage");
    assert_eq!(route(&edge, false, false), "exact");
    edge["containment_rewrite"] = json!("kept");
    assert_eq!(route(&edge, false, true), "exact");
    edge["exact_command_block"] = json!(false);
    assert_eq!(route(&edge, false, true), "rendered");
    edge["workspace"] = json!(true);
    edge["recording"] = json!(false);
    assert_eq!(
        legacy(&serde_json::to_vec(&edge).unwrap()).unwrap()["worker_handoff"],
        "rendered"
    );
}
