use super::*;
use guard_command::native_command_catalog::packaged_command_catalog;
use guard_command::{parse_command, CommandModelRequestV1};
use guard_contracts::{NativeCommandControlBindingV1, NativeExtensionControlLayerV1};
use serde_json::{json, Value};

fn digest64(seed: u8) -> String {
    format!("{seed:02x}").repeat(32)
}

fn valid_control_snapshot() -> NativeCommandControlBindingV1 {
    let layer = NativeExtensionControlLayerV1 {
        schema_version: "1.0.0".to_owned(),
        kind: "local-admin".to_owned(),
        catalog_digest: digest64(0xaa),
        global_lockdown: false,
        controls: Vec::new(),
    };
    let mut binding = NativeCommandControlBindingV1 {
        active_security_digest: None,
        schema: guard_contracts::NATIVE_COMMAND_CONTROL_BINDING_SCHEMA.to_owned(),
        program_digest: digest64(0x11),
        catalog_digest: digest64(0xaa),
        trust_digest: digest64(0x22),
        health: "protected".to_owned(),
        revision: 1,
        managed_revision: 1,
        effective_digest: String::new(),
        layers: vec![layer],
        authority: None,
    };
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    binding
}

fn observations_digest() -> String {
    let batch = json!({
        "observations": [],
        "permission_observations": [],
        "evaluation_error": Value::Null,
    });
    guard_command::native_command_program::digest_value(
        b"hol-guard.native-command-observations.v1\0",
        &batch,
    )
    .unwrap()
}

fn canonical_command(command: &str) -> Value {
    let model = parse_command(&CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .expect("command parses");
    serde_json::to_value(model).expect("command model serializes")
}

/// A real home directory for the private-scope fence, on any host.
fn test_home() -> std::path::PathBuf {
    let home = std::env::temp_dir().join("rtm008-home");
    std::fs::create_dir_all(&home).ok();
    home
}

fn request_json(command: &str, snapshot: &NativeCommandControlBindingV1) -> Value {
    let registry = packaged_command_catalog().unwrap();
    let command_extensions = json!({
        "schema": guard_contracts::NATIVE_COMMAND_OBSERVATIONS_SCHEMA,
        "binding": {
            "schema": guard_contracts::NATIVE_COMMAND_RECEIPT_BINDING_SCHEMA,
            "program_digest": registry.program_digest,
            "catalog_digest": registry.catalog_digest,
            "trust_digest": snapshot.trust_digest,
            "control_revision": snapshot.revision,
            "managed_control_revision": snapshot.managed_revision,
            "control_effective_digest": snapshot.effective_digest,
            "observations_digest": observations_digest(),
            "observation_count": 0,
            "uncertainty_count": 0,
        },
        "observations": [],
        "permission_observations": [],
        "evaluation_error": Value::Null,
    });
    let evidence = json!({
        "command_model": { "normalized_text": command.trim() },
        "command_extensions": command_extensions,
        "decision": "deny",
        "policy_action": "review",
        "minimum_action": "review",
        "explicitly_benign": false,
    });
    json!({
        "operation": "command_effect_decide",
        "request": {
            "schema": COMMAND_EFFECT_REQUEST_SCHEMA,
            "request_id": "req-test",
            "command_text": command,
            "canonical_command": canonical_command(command),
            "compatibility_action_class": Value::Null,
            "compatibility_reason": Value::Null,
            "native_extension_evidence": evidence,
            "control_snapshot": serde_json::to_value(snapshot).unwrap(),
            "workflow_authorization": Value::Null,
            "cwd": std::env::temp_dir(),
            "home_dir": test_home(),
        }
    })
}

#[test]
fn command_effect_op_decides_over_resident_transport() {
    let snapshot = valid_control_snapshot();

    let out = crate::resident_protocol::evaluate_resident_bytes(
        request_json("ls -la", &snapshot).to_string().as_bytes(),
        None,
    )
    .expect("benign op should return bytes");
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["status"], "ok", "benign op errored: {}", v["code"]);
    assert_eq!(v["schema"], COMMAND_EFFECT_RESULT_SCHEMA);

    let out = crate::resident_protocol::evaluate_resident_bytes(
        request_json("cat ~/.ssh/id_rsa", &snapshot)
            .to_string()
            .as_bytes(),
        None,
    )
    .expect("secret-read op should return bytes");
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["status"], "ok", "secret-read op errored: {}", v["code"]);
    let payload = v["payload"].as_object().expect("payload object");
    let text = serde_json::to_string(payload).unwrap();
    assert!(
        text.contains("critical.local-secret-read") || text.contains("shell-read-floors"),
        "expected shell-read factor in payload: {text}"
    );
}

fn decide(request: &Value) -> Value {
    let out =
        crate::resident_protocol::evaluate_resident_bytes(request.to_string().as_bytes(), None)
            .expect("op returns bytes");
    serde_json::from_slice(&out).unwrap()
}

#[test]
fn forged_control_layers_are_refused_before_evaluation() {
    let snapshot = valid_control_snapshot();
    let mut request = request_json("ls -la", &snapshot);
    // Enable a permission while keeping the digest the evidence names.
    request["request"]["control_snapshot"]["layers"][0]["controls"] = json!([{
        "target_kind": "permission",
        "target_id": "command.git.permission.add",
        "state": "enabled",
    }]);
    let result = decide(&request);
    assert_eq!(result["status"], "error");
    assert_eq!(result["code"], "native_command_control_digest_mismatch");
}

#[test]
fn counterfactual_permissions_apply_after_the_binding_is_validated() {
    let snapshot = valid_control_snapshot();
    let mut request = request_json("ls -la", &snapshot);
    request["request"]["counterfactual_enabled_permission_ids"] =
        json!(["command.git.permission.add"]);
    let result = decide(&request);
    assert_eq!(result["status"], "ok", "{}", result["code"]);
    let enabled = &result["payload"]["control_resolution"]["composed"]["controls"];
    assert!(
        enabled.to_string().contains("command.git.permission.add"),
        "overlay not applied: {enabled}"
    );

    for ids in [
        json!(["not-a-permission"]),
        json!([
            "command.a.permission.b",
            "command.a.permission.c",
            "command.a.permission.d",
            "command.a.permission.e"
        ]),
    ] {
        request["request"]["counterfactual_enabled_permission_ids"] = ids;
        let result = decide(&request);
        assert_eq!(result["status"], "error");
        assert_eq!(
            result["code"],
            "native_command_effect_invalid_counterfactual"
        );
    }
}

#[test]
fn command_effect_op_rejects_bad_schema() {
    let snapshot = valid_control_snapshot();
    let mut req = request_json("ls", &snapshot);
    req["request"]["schema"] = json!("bogus");
    let out = crate::resident_protocol::evaluate_resident_bytes(req.to_string().as_bytes(), None)
        .expect("bad-schema op should still return bytes");
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["status"], "error");
    assert_eq!(v["code"], "native_command_effect_schema_mismatch");
}

fn batch_json(commands: &[&str], snapshot: &NativeCommandControlBindingV1) -> Value {
    let items: Vec<Value> = commands
        .iter()
        .enumerate()
        .map(|(index, command)| {
            let mut item = request_json(command, snapshot)["request"].clone();
            item["request_id"] = json!(format!("item-{index}"));
            item
        })
        .collect();
    json!({
        "operation": "command_effect_decide_batch",
        "request": {
            "schema": COMMAND_EFFECT_BATCH_REQUEST_SCHEMA,
            "request_id": "batch-test",
            "items": items,
        }
    })
}

fn run_batch(request: &Value) -> Value {
    let out =
        crate::resident_protocol::evaluate_resident_bytes(request.to_string().as_bytes(), None)
            .expect("batch op should return bytes");
    serde_json::from_slice(&out).unwrap()
}

#[test]
fn batch_matches_single_op_per_item_with_bound_hashes() {
    let snapshot = valid_control_snapshot();
    let commands = ["ls -la", "cat ~/.ssh/id_rsa", "echo hi"];
    let batch = run_batch(&batch_json(&commands, &snapshot));
    assert_eq!(batch["status"], "ok");
    assert_eq!(batch["schema"], COMMAND_EFFECT_BATCH_RESULT_SCHEMA);
    let items = batch["items"].as_array().expect("items");
    assert_eq!(items.len(), commands.len());
    for (index, command) in commands.iter().enumerate() {
        let mut single = request_json(command, &snapshot);
        single["request"]["request_id"] = json!(format!("item-{index}"));
        let out =
            crate::resident_protocol::evaluate_resident_bytes(single.to_string().as_bytes(), None)
                .unwrap();
        let single: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            items[index], single,
            "batch item {index} diverged from single op"
        );
        assert!(items[index]["request_sha256"]
            .as_str()
            .unwrap()
            .starts_with("sha256:"));
    }
}

#[test]
fn batch_reports_item_errors_without_failing_siblings() {
    let snapshot = valid_control_snapshot();
    let mut request = batch_json(&["ls", "ls"], &snapshot);
    request["request"]["items"][0]["schema"] = json!("bogus");
    let batch = run_batch(&request);
    assert_eq!(batch["status"], "ok");
    let items = batch["items"].as_array().unwrap();
    assert_eq!(items[0]["status"], "error");
    assert_eq!(items[0]["code"], "native_command_effect_schema_mismatch");
    assert_eq!(items[0]["request_id"], "item-0");
    assert_eq!(items[1]["request_id"], "item-1");
}

#[test]
fn batch_refuses_bad_schema_empty_and_oversized() {
    let snapshot = valid_control_snapshot();

    let mut request = batch_json(&["ls"], &snapshot);
    request["request"]["schema"] = json!("bogus");
    let batch = run_batch(&request);
    assert_eq!(batch["status"], "error");
    assert_eq!(batch["code"], "native_command_effect_batch_schema_mismatch");
    assert_eq!(batch["items"].as_array().unwrap().len(), 0);

    let batch = run_batch(&batch_json(&[], &snapshot));
    assert_eq!(batch["code"], "native_command_effect_batch_empty");

    let many = vec!["ls"; COMMAND_EFFECT_BATCH_MAX_ITEMS + 1];
    let batch = run_batch(&batch_json(&many, &snapshot));
    assert_eq!(batch["status"], "error");
    assert_eq!(batch["code"], "native_command_effect_batch_too_many_items");
    assert_eq!(batch["items"].as_array().unwrap().len(), 0);
}

#[test]
fn batch_refuses_when_aggregate_bytes_exceed_bound() {
    let snapshot = valid_control_snapshot();
    let mut request = batch_json(&["ls"; 8], &snapshot);
    let filler = "x".repeat(COMMAND_EFFECT_BATCH_MAX_BYTES / 4);
    for item in request["request"]["items"].as_array_mut().unwrap() {
        item["command_text"] = json!(filler);
    }
    let batch = run_batch(&request);
    assert_eq!(batch["status"], "error");
    assert!(
        batch["code"] == "native_command_effect_batch_too_large"
            || batch["code"] == "native_command_effect_batch_item_too_large",
        "unexpected code {}",
        batch["code"]
    );
    assert_eq!(batch["items"].as_array().unwrap().len(), 0);
}
