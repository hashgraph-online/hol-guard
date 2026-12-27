use std::io::Write;

use super::*;

/// A shell payload whose transcript records `policy` for its turn.
fn call(policy: &str) -> (tempfile::TempDir, String) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rollout.jsonl");
    writeln!(
        std::fs::File::create(&path).unwrap(),
        r#"{{"type":"turn_context","payload":{{"turn_id":"t1","sandbox_policy":{{"type":"{policy}"}}}}}}"#
    )
    .unwrap();
    let payload = serde_json::json!({
        "tool_name": "Bash",
        "transcript_path": path,
        "turn_id": "t1",
    });
    (directory, payload.to_string())
}

fn unconfined(payload: &str) -> bool {
    sandbox::unconfined(
        &pyjson::parse_mapping_lone_surrogates(payload)
            .unwrap()
            .value,
    )
}

#[test]
fn only_a_turn_codex_does_not_confine_reaches_the_sink() {
    let (_directory, payload) = call("danger-full-access");
    assert!(unconfined(&payload));
    for policy in ["workspace-write", "read-only", "external-sandbox"] {
        let (_directory, payload) = call(policy);
        assert!(!unconfined(&payload), "{policy}");
    }
    assert!(unconfined(r#"{"tool_name":"Bash"}"#));
    assert!(!unconfined(
        r#"{"transcript_path":"/nowhere/a.jsonl","turn_id":"t1"}"#
    ));
}

#[test]
fn the_mark_overrides_a_copy_the_payload_already_carried() {
    let mut data =
        r#"{"tool_name": "Bash", "guard_contained_entry_unavailable": false}"#.to_owned();
    guard_command::contained_entry::mark_unreachable(&mut data);
    let value: serde_json::Value = serde_json::from_str(&data).unwrap();
    assert_eq!(
        value[guard_command::contained_entry::UNREACHABLE_FIELD],
        serde_json::Value::Bool(true)
    );
}
