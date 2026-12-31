//! Transport binding, typed rejection, and size checks for `HookAdapter`.

use guard_contracts::HOOK_ADAPTER_REQUEST_SCHEMA;
use serde_json::{json, Value};

#[test]
fn tagged_objects_reject_duplicate_fields_at_any_depth() {
    let value = json!([
        "d",
        "tool_input",
        ["d", "command", "first", "command", "second"]
    ]);
    assert!(super::ordered_map(&value).is_err());
}

fn resident(request: Value) -> Result<Value, String> {
    crate::resident_protocol::evaluate_resident_bytes(request.to_string().as_bytes(), None)
        .map(|bytes| serde_json::from_slice(&bytes).unwrap())
}

fn envelope(schema: &str, query: Value) -> Value {
    json!({
        "operation": "hook_adapter",
        "request": {"schema": schema, "request_id": "req-adapter", "query": query},
    })
}

fn host() -> Value {
    json!({"tilde_home": "/home/u", "default_home": "/home/u", "cwd": "/work"})
}

#[test]
fn payload_event_precedes_the_cli_default_in_the_bound_envelope() {
    for (fields, expected) in [
        (json!(["d"]), "PreToolUse"),
        (
            json!(["d", "event", " POSTtooluse ", "hook_event_name", "Stop"]),
            "PostToolUse",
        ),
        (
            json!([
                "d",
                "event",
                "\u{1c}",
                "hook_event_name",
                "permissionRequestV2",
                "hook_name",
                "Stop"
            ]),
            "PermissionRequest",
        ),
        (
            json!(["d", "event", 42, "hookEventName", "userPromptSubmitted"]),
            "UserPromptSubmit",
        ),
        (json!(["d", "hook_name", "preToolUse"]), "PreToolUse"),
        (
            json!([
                "d",
                "eventName",
                "Stop",
                "hook_name",
                "beforeShellExecution"
            ]),
            "Stop",
        ),
        (json!(["d", "hookName", "customEvent"]), "customEvent"),
    ] {
        let run = |payload: &Value, event: &str| {
            let reply = resident(envelope(
                HOOK_ADAPTER_REQUEST_SCHEMA,
                json!({
                    "kind": "action_envelope", "event_name": event, "payload": payload,
                    "harness": "codex", "host": host(), "home_dir": null,
                    "workspace": null, "path_env": null, "devin_project_dir": null,
                }),
            ))
            .unwrap();
            assert_eq!(reply["status"], "ok", "{reply}");
            super::ordered_map(&reply["payload"]).ok().unwrap()
        };
        let actual = run(&fields, "PreToolUse");
        assert_eq!(
            actual.get("event_name").and_then(super::OValue::as_str),
            Some(expected)
        );
        let explicit = if fields == json!(["d"]) {
            run(&json!(["d", "hook_event_name", expected]), "PostToolUse")
        } else {
            run(&fields, "PostToolUse")
        };
        assert_eq!(
            super::OValue::Map(actual).compact_json(),
            super::OValue::Map(explicit).compact_json()
        );
    }
}

#[test]
fn codex_live_precheck_uses_the_adapter_payload_and_rebuilds_the_envelope() {
    use super::{envelope_map, OValue};

    let adapter = json!({
        "harness": "codex", "event_name": "PreToolUse", "workspace": null,
        "home_dir": null, "path_env": null, "devin_project_dir": null, "host": host(),
        "payload": ["d", "hook_event_name", "PreToolUse", "tool_name", "Bash",
                    "tool_input", ["d", "command", "echo original"]],
    });
    let typed = serde_json::from_value(adapter.clone()).unwrap();
    let (stored, _) = envelope_map(&typed).ok().unwrap();
    let stored: Value = serde_json::from_str(&OValue::Map(stored).compact_json()).unwrap();
    let mut query = json!({
        "kind": "codex_live_precheck", "adapter": adapter,
        "facts": {
            "resolution_action": "allow", "artifact_hash": "fixture-approval-hash",
            "row_request_id": "fixture-live-request", "stored_envelope": stored,
            "previous_resolution_action": null, "previous_status": null,
            "request_id": "fixture-live-request", "authority_resolved": true,
            "hook_event_name": "PreToolUse", "fresh_envelope": stored,
        },
    });
    let check = |query: Value| {
        resident(envelope(HOOK_ADAPTER_REQUEST_SCHEMA, query)).unwrap()["payload"]
            ["review_required"]
            .as_bool()
            .unwrap()
    };
    assert!(check(query.clone()));

    let mut raw_query = query.clone();
    raw_query["adapter"]["payload"] = json!(["d"]);
    let raw_input = |command: &str| {
        format!(
            r#"{{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"echo shadowed","command":"{command}"}}}}"#
        )
    };
    raw_query["hook_input"] = json!(raw_input("echo original"));
    let raw_check = |query| {
        let mut packet = envelope(HOOK_ADAPTER_REQUEST_SCHEMA, query);
        packet["operation"] = json!("codex_live_input");
        resident(packet).unwrap()
    };
    let matching = raw_check(raw_query.clone());
    let mut projection = json!({
        "kind": "codex_live_projection", "adapter": raw_query["adapter"],
        "hook_input": [raw_query["hook_input"]],
    });
    let split = raw_check(projection.clone());
    assert!(split["payload"].get("hook_payload").is_none());
    let mut large = projection.clone();
    let input = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": {"file_path": "example.txt", "content": "x".repeat(1024 * 1024)}
    })
    .to_string();
    let (first, second) = input.split_at(512 * 1024);
    large["hook_input"] = json!([first, second]);
    let facts = raw_check(large.clone());
    assert_eq!(facts["code"], "ok");
    assert!(facts["payload"]["fresh_envelope"].is_object());
    large["adapter"] = Value::Null;
    assert!(raw_check(large)["payload"]["hook_payload"].is_array());
    assert_eq!(split["payload"]["fresh_envelope"], stored);
    assert_eq!(split["payload"]["hook_event_name"], "PreToolUse");
    projection["adapter"]["payload"] = query["adapter"]["payload"].clone();
    assert_eq!(
        raw_check(projection.clone())["code"],
        "native_hook_adapter_payload_invalid"
    );
    projection["adapter"] = Value::Null;
    assert_eq!(
        raw_check(projection.clone())["payload"],
        json!({"hook_payload": matching["payload"]["hook_payload"]})
    );
    projection["hook_input"] = json!([r#"{"\ufdd0":"\ufdd0"}"#]);
    assert_eq!(
        raw_check(projection.clone())["payload"]["hook_payload"],
        json!(["d", "\u{fdd0}", "\u{fdd0}"])
    );
    projection["hook_input"] = json!(["[]"]);
    assert_eq!(
        raw_check(projection)["payload"],
        json!({"hook_payload": null})
    );
    assert_eq!(matching["payload"]["precheck"]["review_required"], true);
    assert_eq!(
        matching["payload"]["hook_payload"],
        query["adapter"]["payload"]
    );
    let mut store_input =
        json!({"adapter": raw_query["adapter"], "hook_input": raw_query["hook_input"]});
    store_input["adapter"]["workspace"] = json!("/caller-supplied-workspace");
    let row_facts = json!({"facts": raw_query["facts"], "workspace": null});
    assert_eq!(
        super::codex_live_input::store_projection(&store_input, &row_facts),
        Some(matching["payload"].clone())
    );
    let mut raw_store_input = json!({"hook_input": raw_query["hook_input"], "host": host()});
    assert_eq!(
        super::codex_live_input::store_projection(&raw_store_input, &row_facts),
        Some(matching["payload"].clone())
    );
    raw_store_input["workspace"] = json!("/caller-supplied-workspace");
    assert!(super::codex_live_input::store_projection(&raw_store_input, &row_facts).is_none());
    raw_query["hook_input"] = json!(raw_input("echo changed"));
    let changed = raw_check(raw_query.clone());
    assert_eq!(changed["payload"]["precheck"]["review_required"], false);
    assert_eq!(changed["payload"]["hook_payload"], Value::Null);
    raw_query["hook_input"] = json!("[1, 2]");
    assert_eq!(
        raw_check(raw_query.clone())["payload"],
        json!({"hook_payload": null})
    );
    raw_query["hook_input"] = json!(r#"{"tool_name":"\ud800"}"#);
    assert_eq!(
        raw_check(raw_query)["code"],
        "native_hook_adapter_raw_input_unrepresentable"
    );

    query["adapter"]["payload"][6][2] = json!("echo changed");
    assert!(!check(query.clone()));
    query["adapter"]["payload"][6][2] = json!("echo original");
    query["adapter"]["payload"][2] = json!("PostToolUse");
    assert!(!check(query));
}

#[test]
fn binds_the_request_and_answers_command_detail() {
    let reply = resident(envelope(
        HOOK_ADAPTER_REQUEST_SCHEMA,
        json!({"kind": "command_detail", "text": "echo hi", "home_dir": null, "host": host()}),
    ))
    .unwrap();
    assert_eq!(reply["status"], "ok");
    assert_eq!(reply["code"], "ok");
    assert_eq!(reply["schema"], "guard-hook-adapter-result.v1");
    assert_eq!(reply["request_id"], "req-adapter");
    assert!(reply["request_sha256"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert_eq!(reply["payload"]["text"], "echo hi");
}

#[test]
fn rejects_wrong_schema_and_unknown_fields() {
    let query = json!({"kind": "apply_patch_paths", "tool_input": ["d"]});
    assert_eq!(
        resident(envelope("bogus", query.clone())).unwrap_err(),
        "native_hook_adapter_schema_mismatch"
    );
    let surprise = json!({"kind": "apply_patch_paths", "tool_input": ["d"], "surprise": true});
    assert!(resident(envelope(HOOK_ADAPTER_REQUEST_SCHEMA, surprise)).is_err());
}

#[test]
fn unsupported_harness_is_a_typed_rejection() {
    let reply = resident(envelope(
        HOOK_ADAPTER_REQUEST_SCHEMA,
        json!({
            "kind": "action_envelope",
            "harness": "no-such",
            "event_name": "PreToolUse",
            "payload": ["d"],
            "workspace": null,
            "home_dir": null,
            "devin_project_dir": null,
            "path_env": null,
            "host": host(),
        }),
    ))
    .unwrap();
    assert_eq!(reply["status"], "error");
    assert_eq!(reply["code"], "native_hook_adapter_unsupported_harness");
    assert_eq!(reply["payload"], json!({"harness": "no-such"}));
}

#[test]
fn malformed_wire_values_fail_closed() {
    let reply = resident(envelope(
        HOOK_ADAPTER_REQUEST_SCHEMA,
        json!({"kind": "prepare_payload", "harness": "codex", "payload": ["d", "key"], "devin_project_dir": null}),
    ))
    .unwrap();
    assert_eq!(reply["status"], "error");
    assert_eq!(reply["payload"], Value::Null);
    assert!(reply["code"]
        .as_str()
        .unwrap()
        .starts_with("native_hook_adapter_"));
}

#[test]
fn preparation_keeps_payload_key_order() {
    let reply = resident(envelope(
        HOOK_ADAPTER_REQUEST_SCHEMA,
        json!({
            "kind": "prepare_payload",
            "harness": "codex",
            "payload": ["d", "zeta", 1, "alpha", 2],
            "devin_project_dir": null,
        }),
    ))
    .unwrap();
    assert_eq!(reply["status"], "ok");
    let keys: Vec<&str> = reply["payload"]
        .as_array()
        .unwrap()
        .iter()
        .skip(1)
        .step_by(2)
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(keys, ["zeta", "alpha"]);
}

#[test]
fn oversized_answers_become_a_typed_error() {
    let huge = "a".repeat(1_100_000);
    let command = format!("echo {huge}");
    let reply = resident(envelope(
        HOOK_ADAPTER_REQUEST_SCHEMA,
        json!({"kind": "command_detail", "text": command, "home_dir": null, "host": host()}),
    ));
    // The wire parser caps strings at 1 MiB, so either layer must refuse.
    assert!(reply.is_err() || reply.unwrap()["status"] == "error");
}

#[test]
fn byte_exact_oversize_echoes_travel_as_digest_references() {
    let big = "q".repeat(70_000);
    let reply = resident(envelope(
        HOOK_ADAPTER_REQUEST_SCHEMA,
        json!({
            "kind": "prepare_payload",
            "harness": "codex",
            "payload": ["d", "blob", big, "small", "kept"],
            "devin_project_dir": null,
        }),
    ))
    .unwrap();
    assert_eq!(reply["status"], "ok");
    let body = reply["payload"].as_array().unwrap();
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(big.as_bytes()));
    assert_eq!(body[2], json!(["r", digest]));
    assert_eq!(body[4], "kept");
}

#[test]
fn many_small_strings_over_the_response_cap_fail_closed() {
    let mut payload = vec![json!("d")];
    for index in 0..40 {
        payload.push(json!(format!("k{index}")));
        payload.push(json!(format!("{index:02}{}", "z".repeat(60_000))));
    }
    let reply = resident(envelope(
        HOOK_ADAPTER_REQUEST_SCHEMA,
        json!({
            "kind": "prepare_payload",
            "harness": "codex",
            "payload": payload,
            "devin_project_dir": null,
        }),
    ))
    .unwrap();
    assert_eq!(reply["status"], "error");
    assert_eq!(reply["code"], "native_hook_adapter_response_too_large");
}

#[test]
fn chunked_strings_are_rejoined_and_malformed_chunks_fail_closed() {
    let prepare = |payload: Value| {
        resident(envelope(
            HOOK_ADAPTER_REQUEST_SCHEMA,
            json!({"kind": "prepare_payload", "harness": "codex", "payload": payload, "devin_project_dir": null}),
        ))
        .unwrap()
    };
    let joined = prepare(json!(["d", "blob", ["c", "ab", "", "cd"]]));
    assert_eq!(joined["status"], "ok");
    assert_eq!(joined["payload"], json!(["d", "blob", "abcd"]));
    let part = "p".repeat(300_000);
    let long = prepare(json!(["d", "blob", ["c", part, part, part, part]]));
    assert_eq!(long["status"], "ok");
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
        part.repeat(4).as_bytes(),
    ));
    assert_eq!(long["payload"], json!(["d", "blob", ["r", digest]]));
    for bad in [json!(["c", 1]), json!(["c", ["l"]])] {
        let reply = prepare(json!(["d", "blob", bad]));
        assert_eq!(reply["status"], "error");
        assert_eq!(reply["code"], "native_hook_adapter_wire_invalid");
    }
}

#[test]
fn command_text_echoes_of_oversize_commands_travel_as_references() {
    let command = format!("echo {}", "a".repeat(200_000));
    let reply = resident(envelope(
        HOOK_ADAPTER_REQUEST_SCHEMA,
        json!({
            "kind": "command_text",
            "tool_name": "Bash",
            "tool_input": ["d", "command", command],
        }),
    ))
    .unwrap();
    assert_eq!(reply["status"], "ok");
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(command.as_bytes()));
    assert_eq!(reply["payload"]["text"], json!(["r", digest]));
    let short = resident(envelope(
        HOOK_ADAPTER_REQUEST_SCHEMA,
        json!({"kind": "command_text", "tool_name": "Bash", "tool_input": ["d", "command", "echo hi"]}),
    ))
    .unwrap();
    assert_eq!(short["payload"]["text"], "echo hi");
}
