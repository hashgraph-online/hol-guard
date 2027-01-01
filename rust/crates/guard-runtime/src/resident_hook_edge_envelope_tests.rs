use super::{bash_envelope, for_foreign_peer, materialize, CLIENT_SCHEMA};
use guard_contracts::{GuardHookEnvelopeV2, GUARD_HOOK_ENVELOPE_V2_SCHEMA};
use serde_json::{json, Value};

#[test]
fn edge_transport_matches_advertised_features_and_worker_names() {
    use crate::hook_payload_facts_op as facts;
    let plan = super::transport();
    let features = crate::capabilities().features;
    let advertised = |value: &Value| {
        let feature = value.as_str().unwrap();
        assert!(features.iter().any(|entry| entry == feature), "{feature}");
    };
    for key in ["required", "rules", "review"] {
        plan[key].as_array().unwrap().iter().for_each(advertised);
    }
    for key in ["view", "binding"] {
        advertised(&plan[key]);
    }
    plan["optional"]
        .as_object()
        .unwrap()
        .values()
        .for_each(advertised);
    for &alias in facts::PRE_EVENTS
        .iter()
        .chain(facts::POST_EVENTS)
        .chain(facts::PROMPT_EVENTS)
    {
        let event = crate::edge::canonical_event(alias).unwrap();
        let payload = serde_json::Map::from_iter([("event".into(), json!(alias))]);
        assert_eq!(json!(facts::runtime_event(&payload)), json!(event));
        plan["events"][&event]["requires"]
            .as_array()
            .unwrap()
            .iter()
            .for_each(advertised);
    }
}

fn client_request() -> Value {
    json!({
        "schema": CLIENT_SCHEMA,
        "request_id": "fixture-edge",
        "harness": "cursor",
        "event": "PreToolUse",
        "raw_payload": {"tool_name": "shell"},
        "deadline_budget_ms": 250,
        "policy_snapshot": {"generation": 42, "policy_digest": "fixture"},
        "source": {"home_dir": "/example", "guard_home": "/example/guard"},
        "record_receipt": true,
        "containment_sink": {"sink_command": ["guard"]},
        "local_cli_rules": {"store_path": "/example/guard/guard.db", "user_home": "/example",
            "env": {}, "exact_action_control_digest": "fixture"}
    })
}

#[test]
fn client_request_materializes_the_same_envelope_as_the_legacy_wire() {
    let mut client = client_request();
    let mut legacy = client.clone();
    legacy["schema"] = json!(GUARD_HOOK_ENVELOPE_V2_SCHEMA);
    legacy["policy_generation"] = json!(42);
    legacy["record_activity"] = json!(true);
    legacy["record_pre_tool_activity"] = json!(true);
    legacy["containment_sink"]["native_sink"] = json!(true);
    legacy["local_cli_rules"]["review_payload_facts"] = json!(true);

    materialize(&mut client).unwrap();
    materialize(&mut legacy).unwrap();
    assert_eq!(
        serde_json::from_value::<GuardHookEnvelopeV2>(client).unwrap(),
        serde_json::from_value::<GuardHookEnvelopeV2>(legacy).unwrap()
    );
}

#[test]
fn client_request_cannot_override_fields_the_resident_derives() {
    let mut generation = client_request();
    generation["policy_generation"] = json!(7);
    let mut sink = client_request();
    sink["containment_sink"]["native_sink"] = json!(false);
    let mut rules = client_request();
    rules["local_cli_rules"]["review_payload_facts"] = json!(false);
    let mut invalid_record = client_request();
    invalid_record["record_activity"] = json!("invalid");
    let mut invalid_source_route = client_request();
    invalid_source_route["source_route_harness"] = json!(true);
    let mut duplicate_source_authority = client_request();
    duplicate_source_authority["source_route_harness"] = json!("cursor");
    duplicate_source_authority["source"]["source_ref_external_allowed"] = json!(true);
    for mut request in [
        generation,
        sink,
        rules,
        invalid_record,
        invalid_source_route,
        duplicate_source_authority,
    ] {
        assert_eq!(
            materialize(&mut request),
            Err("native_request_schema_unsupported".to_owned())
        );
    }
}

#[test]
fn external_sources_follow_the_route_instead_of_the_review_harness() {
    for (route, review, allowed) in [
        (" OMP ", "cursor", true),
        ("cursor", "omp", false),
        ("oh-my-pi", "omp", false),
    ] {
        let mut client = client_request();
        client["source_route_harness"] = json!(route);
        client["harness"] = json!(review);
        let legacy = for_foreign_peer(&mut client).unwrap().unwrap();
        let request: GuardHookEnvelopeV2 = serde_json::from_slice(&legacy).unwrap();
        assert_eq!(request.source.source_ref_external_allowed, allowed);
    }
}

#[test]
fn a_client_without_receipt_or_exact_rule_does_not_gain_evidence_flags() {
    let mut client = client_request();
    client["record_receipt"] = json!(false);
    client["harness"] = json!("claude-code");
    client["local_cli_rules"]["exact_action_control_digest"] = Value::Null;
    materialize(&mut client).unwrap();
    let request = serde_json::from_value::<GuardHookEnvelopeV2>(client).unwrap();
    assert!(!request.record_activity);
    assert!(!request.record_pre_tool_activity);
    assert!(!request.containment_sink.unwrap().native_sink);
    assert!(!request.local_cli_rules.unwrap().review_payload_facts);
}

#[test]
fn the_managed_client_encodes_the_legacy_envelope_for_a_foreign_peer() {
    let mut client = client_request();
    let legacy = for_foreign_peer(&mut client).unwrap().unwrap();
    let request: GuardHookEnvelopeV2 = serde_json::from_slice(&legacy).unwrap();
    assert_eq!(request.schema, GUARD_HOOK_ENVELOPE_V2_SCHEMA);
    assert_eq!(request.policy_generation, 42);
    assert!(request.record_activity && request.record_pre_tool_activity);
    assert_eq!(for_foreign_peer(&mut client), Ok(None));
}

#[test]
fn a_foreign_peer_reviews_post_tool_without_evidence_it_cannot_acknowledge() {
    let mut client = client_request();
    client["event"] = json!("PostToolUse");
    client["post_tool_evidence_ack"] = json!(true);
    let bytes = for_foreign_peer(&mut client).unwrap().unwrap();
    let request: GuardHookEnvelopeV2 = serde_json::from_slice(&bytes).unwrap();
    assert!(!request.post_tool_evidence_ack);
    assert!(
        !request.record_receipt && !request.record_activity && !request.record_pre_tool_activity
    );
}

/// The sink reports the folder the tool named as its own, so the envelope has
/// to say when that folder is not the session's.
#[test]
fn a_bash_call_that_named_a_folder_says_the_session_folder_is_unknown() {
    let request = |folders: &[(&str, Value)]| {
        let mut payload = json!({"hook_event_name": "PreToolUse", "tool_name": "bash",
            "tool_input": {"command": "git status --short"}});
        for (container, folder) in folders {
            payload[*container]["command"] = json!("git status --short");
            payload[*container]["cwd"] = folder.clone();
        }
        bash_envelope(
            &serde_json::to_vec(&json!({
                "request_id": "fixture-edge", "harness": "omp", "cwd": "/example/project",
                "home_dir": "/example", "guard_home": "/example/guard",
                "execution_environment": {}, "snapshot": {"generation": 42},
                "payload": payload,
            }))
            .unwrap(),
        )
        .unwrap()
    };
    let field = guard_command::pretool::git_session_directory::COMMAND_DIRECTORY_FIELD;
    let folder = || json!("/example/project");
    for folders in [
        &[("tool_input", folder())][..],
        &[("toolInput", folder())],
        &[("arguments", folder())],
        &[("toolInput", folder()), ("arguments", json!("/example"))],
        &[("tool_input", Value::Null)],
        &[("tool_input", folder()), ("toolInput", json!(7))],
    ] {
        let moved = request(folders);
        let payload = &moved["raw_payload"];
        assert_eq!(payload[field], json!(true), "{folders:?}");
        assert_eq!(payload["cwd"], json!("/example/project"));
        for container in ["tool_input", "toolInput", "arguments"] {
            assert_eq!(payload[container].get("cwd"), None, "{folders:?}");
        }
    }
    let stayed = request(&[]);
    assert_eq!(stayed["raw_payload"].get(field), None);
}
