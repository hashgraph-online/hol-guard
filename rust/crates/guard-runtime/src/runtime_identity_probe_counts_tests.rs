use super::*;

#[test]
fn instance_counts_keep_unknown_and_unidentified_distinct() {
    let artifacts = BTreeMap::from([
        (
            "artifact:known".to_owned(),
            json!({"executable_sha256": "synthetic-digest"}),
        ),
        (
            "artifact:unknown".to_owned(),
            json!({"executable_sha256": null}),
        ),
    ]);
    let instances = [
        json!({"state": "running", "artifact_id": "artifact:known"}),
        json!({"state": "running", "artifact_id": "artifact:unknown"}),
        json!({"state": "exited", "artifact_id": "artifact:unknown"}),
        json!({"state": "unknown", "artifact_id": "artifact:unknown"}),
    ];
    assert_eq!(
        instance_counts(&instances, &artifacts),
        json!({"running": 2, "exited": 1, "unidentified": 1})
    );
    assert_eq!(
        instance_counts(&[], &artifacts),
        json!({"running": 0, "exited": 0, "unidentified": 0})
    );
}
