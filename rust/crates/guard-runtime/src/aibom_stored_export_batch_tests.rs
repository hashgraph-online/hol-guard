use super::*;
use serde_json::json;

fn input(home: &Path) -> Value {
    json!({
        "schema": BATCH_SCHEMA, "cwd": home, "report_home": home, "user_home": home, "python_minor": 14,
        "rows": [
            {"harness":"sample","artifact_id":"snapshot","artifact_type":"skill_file",
             "config_path":"absent.md","present":true,"last_policy_action":"allow"},
            {"harness":"sample","artifact_id":"pending","artifact_name":"A sample skill",
             "artifact_type":"skill_file","config_path":home.join("notes.md"),"present":true},
            {"harness":"sample","artifact_id":"missing","artifact_type":"skill_file",
             "config_path":"~/missing.md","present":true},
        ],
        "snapshot_items": [
            {"harness":"sample","artifact_id":"snapshot","metadata":"{\"versionInfo\":{\"label\":\"old snapshot\"}}"},
            {"harness":"sample","artifact_id":"snapshot","metadata":"{\"versionInfo\":{\"label\":\"new snapshot\"}}"},
            {"harness":"sample","artifact_id":"snapshot","metadata":"{}"},
        ]
    })
}

fn prepare(value: &Value) -> Batch {
    Batch::prepare(&serde_json::to_vec(value).unwrap()).unwrap()
}

#[test]
fn authorized_rows_wait_for_local_trust_and_keep_order_and_redaction() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join("notes.md"), "ordinary sample notes").unwrap();
    let value = input(home.path());
    let batch = prepare(&value);
    let requests: Vec<_> = batch.requests().collect();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].0, 1);
    assert_eq!(requests[0].1["name"], "A sample skill");
    assert_eq!(
        requests[0].1["config_path"],
        json!(home.path().join("notes.md"))
    );
    let rows = batch
        .finish([(
            1,
            r#"{"config_path":"not-allowed","sourceOfTruth":{"label":"sample source"}}"#.to_owned(),
        )])
        .unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row["artifact_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["snapshot", "pending", "missing"]
    );
    assert_eq!(rows[0]["present"], true);
    assert_eq!(rows[0]["versionInfo"]["label"], "new snapshot");
    assert_eq!(rows[0]["trust_verdict"], "allow");
    assert_eq!(rows[1]["config_path"], "{home}/notes.md");
    assert_eq!(rows[1]["sourceLinks"][0]["label"], "sample source");
    assert_eq!(rows[1]["trust_verdict"], "unknown");
    assert_eq!(rows[2]["present"], false);
}

#[test]
fn a_failed_or_unexpected_evidence_response_cannot_return_partial_rows() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join("notes.md"), "ordinary sample notes").unwrap();
    let value = input(home.path());
    for response in [
        Vec::new(),
        vec![(0, "{}".to_owned())],
        vec![(1, "{}".to_owned()), (1, "{}".to_owned())],
        vec![(1, "{}".to_owned()), (2, "{}".to_owned())],
        vec![(1, " ".repeat(MAX_BATCH_BYTES + 1))],
    ] {
        assert_eq!(
            prepare(&value).finish(response),
            Err(StoredExportError::SkillMetadataUnavailable)
        );
    }
    assert_eq!(
        prepare(&value).finish([(1, "not an extension record".to_owned())]),
        Err(StoredExportError::MetadataUnavailable),
    );
}

#[test]
fn refuses_extraneous_fields_and_unbound_caller_context() {
    let home = tempfile::tempdir().unwrap();
    let mut request = input(home.path());
    request["cwd"] = json!("relative-caller");
    assert!(matches!(
        Batch::prepare(&serde_json::to_vec(&request).unwrap()),
        Err(StoredExportError::InventoryPageInvalid)
    ));
    let mut request = input(home.path());
    request["unrequested"] = json!(true);
    assert!(matches!(
        Batch::prepare(&serde_json::to_vec(&request).unwrap()),
        Err(StoredExportError::InventoryPageInvalid)
    ));
}
