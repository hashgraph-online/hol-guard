use super::*;

#[test]
fn refuses_to_persist_postures_after_resident_replacement() {
    let home = test_root("posture-resident-confirmation");
    let snapshot = snapshot_in_mode(&home, "enforce");
    write_posture_state(&home, &snapshot, &KEY, None);
    let mut request = json!({
        "guard_home": home,
        "generation": snapshot.generation,
        "policy_digest": snapshot.policy_digest,
        "postures": {
            "harness_postures": {"pi": "protected"},
            "harness_watch_ends_at_us": {},
            "watch_ends_at_us": null,
        },
        "resident_confirmation": {
            "before": [["resident-v3-abcdef/generation-6.json", 1, 1]],
            "observed": [["resident-v3-abcdef/generation-7.json", 1, 1]],
            "directory": null,
            "resident_generation": 7,
        },
    });
    assert_eq!(
        commit_posture_command(&serde_json::to_vec(&request).unwrap()).unwrap(),
        json!({"resident_changed": true})
    );
    assert!(!home.join(STATE_DIRECTORY).join(SIDECAR_FILE_NAME).exists());

    request["resident_confirmation"]["before"] = json!([]);
    request["resident_confirmation"]["observed"] = json!([]);
    assert_eq!(
        commit_posture_command(&serde_json::to_vec(&request).unwrap()).unwrap(),
        json!({"harness_postures": {"pi": "protected"}})
    );
    assert!(home.join(STATE_DIRECTORY).join(SIDECAR_FILE_NAME).is_file());
}
