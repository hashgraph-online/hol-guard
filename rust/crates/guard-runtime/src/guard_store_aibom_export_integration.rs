//! Compose actual native stored pages with report redaction and caller-bound
//! filesystem observation. Trust scanning is intentionally a separate seam.

use std::cell::Cell;
use std::path::Path;

use guard_command::aibom_reporting::{
    GuardAgentInventorySnapshot, HarnessContext, InventoryItem, ReportingApi, ReportingDeps,
    StoreApi, StoredExportError, StoredExportRedaction, StoredSkillObservation,
    _artifact_rows_from_store,
};
use serde_json::{json, Map, Value};

use super::{insert_inventory, Fixture};
use crate::aibom_stored_skill_path::{observes, ExistsErrors};
use crate::inventory_export_redaction::aibom_extensions::extract;
use crate::MAX_NATIVE_RESPONSE_BYTES;

struct ResidentPages<'a> {
    fixture: &'a Fixture,
    reads: Cell<usize>,
}

impl StoreApi for ResidentPages<'_> {
    fn list_inventory(&self) -> Result<Vec<Map<String, Value>>, StoredExportError> {
        // Durable store/row-plan integration fixture only. Production CLI
        // paging is exercised by the public Python export tests.
        let mut rows = Vec::new();
        let mut args = json!({"harness": null});
        loop {
            self.reads.set(self.reads.get() + 1);
            assert!(self.reads.get() < 8);
            let (reply, bytes) = self.fixture.call("list_artifact_inventory", args.clone());
            assert!(bytes < MAX_NATIVE_RESPONSE_BYTES);
            assert_eq!(reply["status"], "ok", "{reply}");
            let page = &reply["payload"];
            rows.extend(
                page["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row.as_object().unwrap().clone()),
            );
            if page["next"].is_null() {
                return Ok(rows);
            }
            assert_ne!(args["after"], page["next"]);
            args["after"] = page["next"].clone();
        }
    }

    fn get_cloud_sync_profile(&self) -> Option<Value> {
        panic!("stored report must not read cloud profile");
    }

    fn get_cloud_workspace_id(&self) -> Option<Value> {
        panic!("stored report must not read cloud workspace");
    }
}

struct LocalEvidence<'a> {
    cwd: &'a Path,
    user_home: &'a Path,
}

impl ReportingApi for LocalEvidence<'_> {
    fn observe_stored_skill_path(
        &self,
        raw: Option<&Value>,
        _context: &HarnessContext,
    ) -> Result<StoredSkillObservation, StoredExportError> {
        observes(raw, self.cwd, Some(self.user_home), ExistsErrors::Selective)
    }

    fn extract_aibom_metadata_extensions(
        &self,
        metadata: &Map<String, Value>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        // The test sends safe scalar and object fixtures. A production caller
        // still needs to carry ordered JSON without first sorting its keys.
        let ordered =
            serde_json::to_string(metadata).map_err(|_| StoredExportError::MetadataUnavailable)?;
        let redacted = extract(&ordered).map_err(|_| StoredExportError::MetadataUnavailable)?;
        serde_json::from_str(&redacted).map_err(|_| StoredExportError::MetadataUnavailable)
    }

    fn apply_local_trust_metadata(
        &self,
        _artifact: &Map<String, Value>,
        _captured_at: &str,
        _item_kind: &str,
        _metadata: Map<String, Value>,
        _workspace_dir: Option<&Path>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        panic!("fixture paths are either absent or already carry snapshot metadata");
    }

    fn _sync_summary(&self, _store: &dyn StoreApi) -> Map<String, Value> {
        panic!("stored rows do not include cloud synchronization state");
    }
}

#[test]
fn stored_report_projects_real_pages_without_mutating_them() {
    let fixture = Fixture::new("export-projection");
    let home = fixture.home.join("synthetic-home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("present.md"), "Synthetic notes").unwrap();
    for (id, name) in [("observed", "A"), ("absent", "B"), ("unmatched", "C")] {
        insert_inventory(&fixture, id, name, 440 * 1024);
    }
    for (id, name) in [("observed", "present.md"), ("absent", "not-present.md")] {
        fixture.connection.execute(
            "update artifact_inventory set artifact_type = 'skill_file', config_path = ?1 where artifact_id = ?2",
            (home.join(name).to_str().unwrap(), id),
        ).unwrap();
    }
    let metadata = json!({"sourceOfTruth":{"label":"synthetic-source"},"unused":"not-exported"});
    let snapshots = [GuardAgentInventorySnapshot {
        agent_type: "codex".to_owned(),
        items: vec![InventoryItem {
            item_id: "observed".to_owned(),
            metadata: metadata.as_object().unwrap().clone(),
            ..InventoryItem::default()
        }],
        ..GuardAgentInventorySnapshot::default()
    }];
    let context = HarnessContext {
        home_dir: home.clone(),
        ..HarnessContext::default()
    };
    let evidence = LocalEvidence {
        cwd: &home,
        user_home: &home,
    };
    let pages = ResidentPages {
        fixture: &fixture,
        reads: Cell::new(0),
    };
    let deps = ReportingDeps {
        api: &evidence,
        redaction: &StoredExportRedaction { cwd: &home },
        store: &pages,
    };
    let rows =
        _artifact_rows_from_store(&snapshots, &deps, &context, "2030-01-01T00:00:00Z").unwrap();
    assert!(pages.reads.get() > 1);
    assert_eq!(
        rows.iter()
            .map(|row| row["artifact_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["observed", "absent", "unmatched"]
    );
    assert_eq!(rows[0]["config_path"], "{home}/present.md");
    assert_eq!(
        rows[0]["sourceLinks"],
        json!([{"label":"synthetic-source"}])
    );
    assert!(!rows[0].contains_key("unused"));
    assert_eq!(rows[0]["trust_verdict"], "allow");
    assert_eq!(rows[1]["present"], false);
    let stored_present: i64 = fixture
        .connection
        .query_row(
            "select present from artifact_inventory where artifact_id = 'absent'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored_present, 1);
}
