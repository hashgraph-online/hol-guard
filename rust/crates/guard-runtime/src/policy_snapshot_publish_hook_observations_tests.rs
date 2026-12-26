//! Actual publisher framing for optional hook observations, including
//! unchanged ACK and readiness/evidence-consumer receipt binding.

use super::*;

#[test]
fn optional_hook_observations_match_previous_projection_and_keep_ack() {
    let root = home("hook-observation-projection");
    let base = json!({
        "workspaces": [root],
        "inputs": [],
        "local_cli_block_rules": true,
        "evidence_drain": true,
        "connector_setup_notice": true,
        "resident_activity": true,
    });
    let mut raw = base.clone();
    raw["home_dir"] = json!("relative");
    raw["harness_postures"] = json!({"codex":"unsupported"});
    raw["contained_sink_command"] = json!([root, "bad\0arg"]);
    raw["integrity_key_b64"] = json!("YWJj");
    raw["integrity_key_id"] = json!("invalid\0id");
    let mut options = settings(Some(raw.clone()));
    options["normalize_direct_lane"] = true.into();
    options["normalize_direct_hook_state"] = false.into();
    let (answer, pushes) = run_with(&options, &request(&root), |envelope| {
        ack(envelope, "accepted", None)
    });
    assert_eq!(answer["published"]["resident_generation"], 3);
    assert_eq!(pushes[0]["request"]["direct_lane"], base);

    // The previous helper expects the already projected binding. Without
    // the new opt-in it must not silently sanitize a malformed binding.
    options
        .as_object_mut()
        .unwrap()
        .remove("normalize_direct_hook_state");
    let (_, pushes) = run_with(&options, &request(&root), |envelope| {
        ack(envelope, "accepted", None)
    });
    assert!(pushes[0]["request"].get("direct_lane").is_none());
    options["direct_lane"] = base.clone();
    let (_, pushes) = run_with(&options, &request(&root), |envelope| {
        ack(envelope, "accepted", None)
    });
    assert_eq!(pushes[0]["request"]["direct_lane"], base);
}

#[cfg(unix)]
#[test]
fn current_hook_observation_projection_cannot_change_readiness_or_consumer_receipt() {
    let root = home("hook-observation-receipt");
    let publication = "a".repeat(32);
    let lease = json!({"publication": publication, "device": 1, "inode": 2});
    let mut options = settings(Some(json!({
        "workspaces": [root],
        "inputs": [],
        "workspace_readiness_lease": lease,
        "evidence_consumer": publication,
        "evidence_drain": true,
        "home_dir": root,
        "harness_postures": {"codex": "watch"},
        "contained_sink_command": ["relative"],
    })));
    options["normalize_direct_lane"] = true.into();
    options["normalize_direct_hook_state"] = false.into();
    let (answer, pushes) = run_with(&options, &request(&root), |envelope| {
        let binding = &envelope["request"]["direct_lane"];
        assert_eq!(binding["workspace_readiness_lease"], lease);
        assert_eq!(binding["evidence_consumer"], publication);
        assert!(binding.get("contained_sink_command").is_none());
        let mut reply = ack(envelope, "accepted", None);
        let mut value: Value = serde_json::from_str(reply["output"].as_str().unwrap()).unwrap();
        value["workspace_readiness_publication"] = json!(publication);
        reply["output"] = json!(value.to_string());
        reply
    });
    assert_eq!(pushes.len(), 1);
    assert_eq!(
        answer["published"]["workspace_readiness_publication"],
        publication
    );
}
