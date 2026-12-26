use super::*;

#[test]
fn dashboard_broker_requests_keep_paid_and_link_payloads_separate() {
    for (path, allowed, refused) in [
        (
            "/v1/agent-network/broker/register",
            json!({"intent_id":"intent","display_name":"agent","declared_provider":"other","link_existing_uaid":"fixture"}),
            json!({"intent_id":"intent","display_name":"agent","declared_provider":"other","link_existing_uaid":"fixture","quote_id":"id","accepted_fee_credits":7}),
        ),
        (
            "/v1/agent-network/broker/quote",
            json!({"agent_ref":"agent","network_id":"network"}),
            json!({"owner_key":"key","runtime_id":"id"}),
        ),
        (
            "/v1/agent-network/broker/register",
            json!({"intent_id":"intent","display_name":"agent","declared_provider":"other",
                "quote_id":"id","accepted_fee_credits":7}),
            json!({"owner_key":"key","display_name":"agent","declared_provider":"other",
                "link_existing_uaid":"fixture"}),
        ),
        (
            "/v1/agent-network/broker/registration",
            json!({"intent_id":"intent","runtime_id":"id"}),
            json!({"runtime_id":"id"}),
        ),
        (
            "/v1/agent-network/broker/registration",
            json!({"legacy_runtime_id":"id"}),
            json!({"legacy_runtime_id":"id","owner_key":"key"}),
        ),
        (
            "/v1/agent-network/broker/pair",
            json!({"profile_version":1,"action":"list"}),
            json!({"profile_version":1,"action":"list","owner_key":"key"}),
        ),
        (
            "/v1/agent-network/broker/pair",
            json!({"profile_version":1,"action":"setup","scope":"current","name":"River"}),
            json!({"profile_version":1,"action":"setup","profile_id":"id","name":"River"}),
        ),
        (
            "/v1/agent-network/broker/pair",
            json!({"profile_version":1,"action":"approve_device","scope":"current","profile_id":"id","request_id":"request"}),
            json!({"profile_version":1,"action":"approve_device","scope":"current","profile_id":"id","machine_id":"machine"}),
        ),
        (
            "/v1/agent-network/broker/pair",
            json!({"profile_version":1,"action":"rename","scope":"current","profile_id":"id","expected_name":"River","name":"Studio"}),
            json!({"profile_version":1,"action":"rename","scope":"current","profile_id":"id","name":"Studio"}),
        ),
        (
            "/v1/agent-network/broker/pair",
            json!({"intent_id":"intent","runtime_id":"id"}),
            json!({"legacy_runtime_id":"id"}),
        ),
        (
            "/v1/agent-network/broker/pair",
            json!({"intent_id":"intent","runtime_id":"id"}),
            json!({"pairing_code":"fixture"}),
        ),
        (
            "/v1/agent-network/broker/pair",
            json!({"intent_id":"intent","runtime_id":"id","agent_ref":"managed"}),
            json!({"intent_id":"intent","runtime_id":"id","agent_ref":"managed","network_id":"other"}),
        ),
    ] {
        assert!(dashboard_network_payload_allowed(path, &allowed), "{path}");
        assert!(!dashboard_network_payload_allowed(path, &refused), "{path}");
    }
}

#[test]
fn agent_network_dashboard_messaging_finish_requires_both_approval_fields() {
    let path = "/v1/agent-network/setup-messaging";
    let mut finish = json!({
        "network_id": "fixture", "action": "finish", "local": "card-a", "peer": "card-b",
        "comparison": "pair", "local_receipt": "approval-a", "receipt": "approval-b"
    });
    assert!(dashboard_network_payload_allowed(path, &finish));
    finish.as_object_mut().unwrap().remove("local_receipt");
    assert!(!dashboard_network_payload_allowed(path, &finish));
    finish["local_receipt"] = json!("approval-a");
    finish.as_object_mut().unwrap().remove("receipt");
    assert!(!dashboard_network_payload_allowed(path, &finish));
}

#[test]
fn agent_network_dashboard_cannot_use_general_encryption_or_hook_effects() {
    let cancel = format!("/v1/agent-network/hooks/effect/{}/cancel", "a".repeat(64));
    assert!(dashboard_network_payload_allowed(&cancel, &json!({})));
    assert!(!dashboard_network_payload_allowed(
        &cancel,
        &json!({"force":true})
    ));
    assert!(!dashboard_network_payload_allowed(
        &cancel.replace("cancel", "submit"),
        &json!({})
    ));
    let encrypt = "/v1/agent-network/encrypt";
    let hook = "/v1/agent-network/hooks/effect";
    let intent = "/v1/agent-network/broker/intent";
    assert!(dashboard_network_payload_allowed(
        intent,
        &json!({"intent_id":"i","quote_id":null,"check_link":true})
    ));
    assert!(!dashboard_network_payload_allowed(
        intent,
        &json!({"intent_id":"i","quote_id":"paid","check_link":true})
    ));
    assert!(!dashboard_network_payload_allowed(
        intent,
        &json!({"intent_id":"i","quote_id":null,"check_link":true,"uaid":"other"})
    ));
    assert!(dashboard_network_payload_allowed(
        encrypt,
        &json!({"context_documents":{}})
    ));
    assert!(!dashboard_network_payload_allowed(
        encrypt,
        &json!({"plaintext":"AA=="})
    ));
    assert!(!dashboard_network_payload_allowed(
        encrypt,
        &json!({"context":{}})
    ));
    assert!(dashboard_network_payload_allowed(
        hook,
        &json!({"effect":"Submit","binding":{"content_class":"encrypted_context"}})
    ));
    assert!(!dashboard_network_payload_allowed(
        hook,
        &json!({"effect":"Execute","binding":{"content_class":"encrypted_context"}})
    ));
    assert!(!dashboard_network_payload_allowed(
        hook,
        &json!({"effect":"Submit","binding":{"content_class":"work"}})
    ));
}

#[test]
fn agent_network_dashboard_retains_work_cancellation_without_authorizing_execution() {
    assert!(dashboard_network_payload_allowed(
        "/v1/agent-network/work/sample/cancel",
        &json!({})
    ));
    for action in [
        "approve",
        "start",
        "result",
        "control",
        "control-receipt",
        "unknown",
    ] {
        assert!(!dashboard_network_payload_allowed(
            &format!("/v1/agent-network/work/sample/{action}"),
            &json!({})
        ));
    }
}
