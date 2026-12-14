use super::*;
use std::path::Path;

struct Store(Vec<Map<String, Value>>);

impl StoreApi for Store {
    fn list_inventory(&self) -> Result<Vec<Map<String, Value>>, StoredExportError> {
        collect_stored_inventory_pages(|_| Ok(json!({"rows": &self.0})))
    }

    fn get_cloud_sync_profile(&self) -> Option<Value> {
        panic!("export rows must not load a cloud profile")
    }

    fn get_cloud_workspace_id(&self) -> Option<Value> {
        panic!("export rows must not load a cloud workspace")
    }
}

struct TestServices;
impl ReportingApi for TestServices {
    fn observe_stored_skill_path(
        &self,
        raw: Option<&Value>,
        _context: &HarnessContext,
    ) -> Result<StoredSkillObservation, StoredExportError> {
        let Some(path) = raw.and_then(Value::as_str).filter(|p| !p.trim().is_empty()) else {
            return Ok(StoredSkillObservation::NotApplicable);
        };
        if path == "observation-error" {
            return Err(StoredExportError::SkillPathUnavailable);
        }
        let path = PathBuf::from(path);
        Ok(if path.exists() {
            StoredSkillObservation::Present(path)
        } else {
            StoredSkillObservation::Absent
        })
    }

    fn extract_aibom_metadata_extensions(
        &self,
        metadata: &Map<String, Value>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        if metadata.get("testMetadataFault") == Some(&Value::Bool(true)) {
            return Err(StoredExportError::MetadataUnavailable);
        }
        Ok(metadata.get("exampleExtension").map_or_else(Map::new, |v| {
            Map::from_iter([("exampleExtension".to_owned(), v.clone())])
        }))
    }

    fn apply_local_trust_metadata(
        &self,
        artifact: &Map<String, Value>,
        captured_at: &str,
        item_kind: &str,
        _metadata: Map<String, Value>,
        _workspace_dir: Option<&Path>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        assert_eq!(item_kind, "skill");
        let id = artifact["artifact_id"].as_str().unwrap();
        if id == "fixture-unavailable" {
            return Err(StoredExportError::SkillMetadataUnavailable);
        }
        let name = artifact["name"].as_str().unwrap();
        Ok(obj(json!({"exampleExtension": [id, name, captured_at]})))
    }

    fn _sync_summary(&self, _store: &dyn StoreApi) -> Map<String, Value> {
        panic!("export rows must not read cloud sync status")
    }
}

impl RedactionApi for TestServices {
    fn redact_local_path(&self, _path: &Path, _home_dir: &Path) -> String {
        "<path>".to_owned()
    }

    fn _redact_command_value(
        &self,
        _value: &str,
        _home_dir: &Path,
        workspace: Option<&Path>,
    ) -> String {
        assert!(workspace.is_none());
        "<launch>".to_owned()
    }
}

fn obj(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn row(harness: &str, artifact_id: &str) -> Map<String, Value> {
    obj(json!({
        "harness": harness, "artifact_id": artifact_id, "artifact_name": "Sample",
        "artifact_type": "config", "present": true,
    }))
}

fn snapshot(harness: &str, entries: &[(&str, Option<i32>)]) -> GuardAgentInventorySnapshot {
    GuardAgentInventorySnapshot {
        agent_type: harness.to_owned(),
        items: entries
            .iter()
            .map(|(name, tag)| InventoryItem {
                item_id: (*name).to_owned(),
                metadata: tag.map_or_else(Map::new, |v| obj(json!({"exampleExtension":v}))),
                ..InventoryItem::default()
            })
            .collect(),
        ..GuardAgentInventorySnapshot::default()
    }
}

fn project_result(
    store: &dyn StoreApi,
    snapshots: &[GuardAgentInventorySnapshot],
) -> Result<Vec<Map<String, Value>>, StoredExportError> {
    _artifact_rows_from_store(
        snapshots,
        &ReportingDeps {
            api: &TestServices,
            redaction: &TestServices,
            store,
        },
        &HarnessContext::default(),
        "2030-01-01T00:00:00Z",
    )
}

fn project(store: &Store, snapshots: &[GuardAgentInventorySnapshot]) -> Vec<Map<String, Value>> {
    project_result(store, snapshots).unwrap()
}

#[test]
fn stored_export_respects_tuple_identity_order_and_last_nonempty_metadata() {
    let store = Store(vec![
        row("example", "name\u{1f}part"),
        row("example\u{1f}name", "part"),
        row("example", "unknown"),
    ]);
    let snapshots = [
        snapshot("example", &[("name\u{1f}part", Some(1)), ("unknown", None)]),
        snapshot("example\u{1f}name", &[("part", Some(2))]),
        snapshot(
            "example",
            &[("name\u{1f}part", Some(3)), ("name\u{1f}part", None)],
        ),
    ];
    let result = project(&store, &snapshots);
    assert_eq!(result.len(), 3);
    assert_eq!(result[0]["artifact_id"], "name\u{1f}part");
    assert_eq!(result[0]["exampleExtension"], 3);
    assert_eq!(result[1]["artifact_id"], "part");
    assert_eq!(result[1]["exampleExtension"], 2);
    assert!(!result[2].contains_key("exampleExtension"));
}

#[test]
fn stored_export_preserves_redaction_skill_presence_and_verdict_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let present = dir.path().join("present.md");
    let absent = dir.path().join("absent.md");
    std::fs::write(&present, "Synthetic skill").unwrap();
    let skill = |id, path: &Path| {
        obj(json!({
            "harness": "example", "artifact_type": "skill_file", "artifact_id": id,
            "artifact_name": "", "config_path": path, "launch_command": "synthetic command",
            "present": true, "last_policy_action": "",
        }))
    };
    let store = Store(vec![
        skill("present", &present),
        skill("absent", &absent),
        skill("snapshot", &absent),
    ]);
    let borrowed = snapshot("example", &[("snapshot", Some(4))]);
    let rows = project(&store, &[borrowed]);
    for row in &rows {
        assert_eq!(row["config_path"], "<path>");
        assert_eq!(row["launch_command"], "<launch>");
        assert_eq!(row["trust_verdict"], "unknown");
        assert_eq!(row["last_policy_action"], "");
    }
    assert_eq!(
        rows[0]["exampleExtension"],
        json!(["present", "present", "2030-01-01T00:00:00Z"])
    );
    assert_eq!(rows[0]["present"], true);
    assert_eq!(rows[1]["present"], false);
    assert!(!rows[1].contains_key("exampleExtension"));
    assert_eq!(rows[2]["present"], true);
    assert_eq!(rows[2]["exampleExtension"], 4);
}

#[test]
fn stored_export_never_returns_partial_rows_after_path_or_inventory_failure() {
    let invalid = obj(json!({
        "harness": "example", "artifact_type": "skill_file", "artifact_id": "known",
        "artifact_name": "Known", "config_path": "observation-error", "present": true,
    }));
    let earlier = obj(json!({
        "harness": "example", "artifact_type": "config", "artifact_id": "first",
        "artifact_name": "First", "config_path": "observation-error", "present": true,
    }));
    // The same path is not observed for the non-skill row. A snapshot match does
    // not suppress the legacy skill path observation or any resulting failure.
    assert_eq!(project(&Store(vec![earlier.clone()]), &[]).len(), 1);
    let inventory = Store(vec![earlier, invalid]);
    let metadata = snapshot("example", &[("known", Some(7))]);
    assert_eq!(
        project_result(&inventory, &[metadata]),
        Err(StoredExportError::SkillPathUnavailable)
    );

    struct FailedStore;
    impl StoreApi for FailedStore {
        fn list_inventory(&self) -> Result<Vec<Map<String, Value>>, StoredExportError> {
            Err(StoredExportError::InventoryUnavailable)
        }
        fn get_cloud_sync_profile(&self) -> Option<Value> {
            panic!("export rows must not load a cloud profile")
        }
        fn get_cloud_workspace_id(&self) -> Option<Value> {
            panic!("export rows must not load a cloud workspace")
        }
    }
    assert_eq!(
        project_result(&FailedStore, &[]),
        Err(StoredExportError::InventoryUnavailable)
    );
}

#[test]
fn complete_stored_export_uses_the_supplied_home_for_production_redaction() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("fixture-home");
    std::fs::create_dir(&home).unwrap();
    let entry = home.join("settings.txt");
    let original = obj(json!({
        "harness": "example", "artifact_type": "config", "artifact_id": "fixture",
        "config_path": entry, "launch_command": "fixture-input", "present": true,
    }));
    let config = HarnessContext {
        home_dir: home,
        ..HarnessContext::default()
    };
    let store = Store(vec![original.clone()]);
    let deps = ReportingDeps {
        api: &TestServices,
        redaction: &StoredExportRedaction { cwd: root.path() },
        store: &store,
    };
    let result = _artifact_rows_from_store(&[], &deps, &config, "2030-01-01T00:00:00Z").unwrap();
    assert_eq!(result[0]["config_path"], "{home}/settings.txt");
    assert_eq!(result[0]["launch_command"], "fixture-input");
    assert!(!serde_json::to_string(&result)
        .unwrap()
        .contains("fixture-home"));
    assert_eq!(store.0[0], original);
}

#[test]
fn metadata_failures_never_publish_partial_export_rows() {
    let mut invalid_snapshot = snapshot("example", &[("first", Some(1)), ("second", Some(2))]);
    invalid_snapshot.items[1]
        .metadata
        .insert("testMetadataFault".into(), Value::Bool(true));
    let initial = row("example", "first");
    assert_eq!(
        project_result(&Store(vec![initial.clone()]), &[invalid_snapshot]),
        Err(StoredExportError::MetadataUnavailable),
    );
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("fixture.md");
    std::fs::write(&file, "synthetic data").unwrap();
    let stored_only = obj(json!({
        "harness": "example", "artifact_id": "fixture-unavailable",
        "artifact_type": "skill_file", "config_path": file, "present": true,
    }));
    assert_eq!(
        project_result(&Store(vec![initial, stored_only]), &[]),
        Err(StoredExportError::SkillMetadataUnavailable),
    );
}

#[test]
fn local_trust_work_completes_only_with_selected_extensions() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("prefs.md");
    std::fs::write(&path, "Synthetic preference").unwrap();
    let stored = obj(json!({
        "harness": "sample",
        "artifact_id": "prefs",
        "artifact_type": "skill_file",
        "artifact_name": "Test preferences",
        "config_path": path,
        "present": true,
    }));
    let store = Store(Vec::new());
    let deps = ReportingDeps {
        api: &TestServices,
        redaction: &TestServices,
        store: &store,
    };
    let StoredExportRowPlan::NeedsLocalTrust(work) = prepare_stored_export_row(
        &stored,
        &ArtifactMetadataIndex::new(),
        &deps,
        &HarnessContext::default(),
    )
    .unwrap() else {
        panic!("a stored-only live skill needs local trust evidence")
    };
    assert_eq!(work.artifact()["config_path"], json!(path));
    assert_eq!(work.base_metadata()["artifactType"], "skill_file");
    let trusted = obj(json!({
        "exampleExtension": "selected",
        "config_path": "unfiltered-path-must-not-overwrite",
    }));
    let result = work.finish(&TestServices, &trusted).unwrap();
    assert_eq!(result["config_path"], "<path>");
    assert_eq!(result["exampleExtension"], "selected");
    assert_eq!(result["trust_verdict"], "unknown");
}
