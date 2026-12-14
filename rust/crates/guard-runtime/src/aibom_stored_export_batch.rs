//! Prepare bounded stored-export rows and finish them only when the existing
//! local trust provider has answered every requested row. Collection of
//! snapshots and the caller's authorized inventory read stay separate.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use guard_command::aibom_reporting::{
    prepare_stored_export_row, ArtifactMetadataIndex, HarnessContext, ReportingApi, ReportingDeps,
    StoreApi, StoredExportError, StoredExportRedaction, StoredExportRowPlan,
    StoredSkillObservation,
};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::aibom_stored_skill_path::{observes, ExistsErrors};
use crate::inventory_export_redaction::aibom_extensions::extract;

const BATCH_SCHEMA: &str = "guard.aibom-stored-export-batch.v1";
pub(super) const MAX_BATCH_BYTES: usize = 1024 * 1024;
const MAX_ROWS: usize = 256;
const MAX_SNAPSHOT_ITEMS: usize = 2048;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchInput {
    schema: String,
    /// Host values supplied by the reporting CLI, never the resident's own
    /// process CWD, default home, or Python version.
    cwd: PathBuf,
    report_home: PathBuf,
    user_home: Option<PathBuf>,
    python_minor: u16,
    rows: Vec<Map<String, Value>>,
    snapshot_items: Vec<SnapshotItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotItem {
    harness: String,
    artifact_id: String,
    /// JSON text preserves producer key order for the existing export redactor.
    metadata: String,
}

struct ExportServices<'a> {
    cwd: &'a Path,
    user_home: Option<&'a Path>,
    exists_errors: ExistsErrors,
}

impl ReportingApi for ExportServices<'_> {
    fn observe_stored_skill_path(
        &self,
        raw: Option<&Value>,
        _context: &HarnessContext,
    ) -> Result<StoredSkillObservation, StoredExportError> {
        observes(raw, self.cwd, self.user_home, self.exists_errors)
    }

    fn extract_aibom_metadata_extensions(
        &self,
        _metadata: &Map<String, Value>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        // This batch uses the real ordered redactor before creating a map.
        Err(StoredExportError::MetadataUnavailable)
    }

    fn apply_local_trust_metadata(
        &self,
        _artifact: &Map<String, Value>,
        _captured_at: &str,
        _item_kind: &str,
        _metadata: Map<String, Value>,
        _workspace_dir: Option<&Path>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        Err(StoredExportError::SkillMetadataUnavailable)
    }

    fn _sync_summary(&self, _store: &dyn StoreApi) -> Map<String, Value> {
        Map::new()
    }
}

impl StoreApi for ExportServices<'_> {
    fn list_inventory(&self) -> Result<Vec<Map<String, Value>>, StoredExportError> {
        // This stage cannot broaden the caller's inventory read.
        Err(StoredExportError::InventoryUnavailable)
    }

    fn get_cloud_sync_profile(&self) -> Option<Value> {
        None
    }

    fn get_cloud_workspace_id(&self) -> Option<Value> {
        None
    }
}

fn extract_ordered(metadata: &str) -> Result<Map<String, Value>, StoredExportError> {
    let extensions = extract(metadata).map_err(|_| StoredExportError::MetadataUnavailable)?;
    // Refuse values the native report envelope cannot represent unchanged.
    serde_json::from_str(&extensions).map_err(|_| StoredExportError::MetadataUnavailable)
}

pub(super) struct Batch {
    plans: Vec<StoredExportRowPlan>,
}

impl Batch {
    pub(super) fn prepare(bytes: &[u8]) -> Result<Self, StoredExportError> {
        if bytes.len() > MAX_BATCH_BYTES {
            return Err(StoredExportError::InventoryPageInvalid);
        }
        let input: BatchInput =
            serde_json::from_slice(bytes).map_err(|_| StoredExportError::InventoryPageInvalid)?;
        if input.schema != BATCH_SCHEMA
            || input.rows.len() > MAX_ROWS
            || input.snapshot_items.len() > MAX_SNAPSHOT_ITEMS
            || input.python_minor < 10
            || !input.cwd.is_absolute()
            || !input.report_home.is_absolute()
            || input
                .user_home
                .as_ref()
                .is_some_and(|home| !home.is_absolute())
        {
            return Err(StoredExportError::InventoryPageInvalid);
        }
        let mut metadata = ArtifactMetadataIndex::new();
        for item in input.snapshot_items {
            let extensions = extract_ordered(&item.metadata)?;
            if !extensions.is_empty() {
                metadata.insert((item.harness, item.artifact_id), extensions);
            }
        }
        let services = ExportServices {
            cwd: &input.cwd,
            user_home: input.user_home.as_deref(),
            exists_errors: if input.python_minor >= 14 {
                ExistsErrors::NotPresent
            } else {
                ExistsErrors::Selective
            },
        };
        let deps = ReportingDeps {
            api: &services,
            redaction: &StoredExportRedaction { cwd: &input.cwd },
            store: &services,
        };
        let context = HarnessContext {
            home_dir: input.report_home,
            ..HarnessContext::default()
        };
        let plans = input
            .rows
            .iter()
            .map(|row| prepare_stored_export_row(row, &metadata, &deps, &context))
            .collect::<Result<_, _>>()?;
        Ok(Self { plans })
    }

    pub(super) fn binding(&self, original: &[u8]) -> Result<String, StoredExportError> {
        use sha2::{Digest, Sha256};

        let mut digest = Sha256::new();
        digest.update(BATCH_SCHEMA.as_bytes());
        digest.update((original.len() as u64).to_be_bytes());
        digest.update(original);
        digest.update((self.plans.len() as u64).to_be_bytes());
        for plan in &self.plans {
            plan.bind(&mut digest)?;
        }
        Ok(hex::encode(digest.finalize()))
    }

    /// Only the pending provider requests are visible between stages; none of
    /// the report rows leave the batch until every response is present.
    pub(super) fn requests(&self) -> impl Iterator<Item = (usize, &Map<String, Value>)> {
        self.plans
            .iter()
            .enumerate()
            .filter_map(|(index, plan)| match plan {
                StoredExportRowPlan::NeedsLocalTrust(work) => Some((index, work.artifact())),
                StoredExportRowPlan::Complete(_) => None,
            })
    }

    pub(super) fn finish(
        self,
        responses: impl IntoIterator<Item = (usize, String)>,
    ) -> Result<Vec<Map<String, Value>>, StoredExportError> {
        let mut evidence = BTreeMap::new();
        let mut bytes: usize = 0;
        for (index, metadata) in responses {
            bytes = bytes.saturating_add(metadata.len());
            if bytes > MAX_BATCH_BYTES
                || evidence.len() >= MAX_ROWS
                || evidence.insert(index, metadata).is_some()
            {
                return Err(StoredExportError::SkillMetadataUnavailable);
            }
        }
        let mut rows = Vec::with_capacity(self.plans.len());
        for (index, plan) in self.plans.into_iter().enumerate() {
            let row = match plan {
                StoredExportRowPlan::Complete(row) => row,
                StoredExportRowPlan::NeedsLocalTrust(work) => {
                    let metadata = evidence
                        .remove(&index)
                        .ok_or(StoredExportError::SkillMetadataUnavailable)?;
                    let selected = extract_ordered(&metadata)?;
                    work.finish(&AlreadyRedacted, &selected)?
                }
            };
            rows.push(row);
        }
        if !evidence.is_empty() {
            return Err(StoredExportError::SkillMetadataUnavailable);
        }
        Ok(rows)
    }
}

/// This is only fed output of the ordered export redactor above. The other
/// ReportingApi methods deliberately cannot observe or enrich anything.
struct AlreadyRedacted;

impl ReportingApi for AlreadyRedacted {
    fn extract_aibom_metadata_extensions(
        &self,
        metadata: &Map<String, Value>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        Ok(metadata.clone())
    }
    fn observe_stored_skill_path(
        &self,
        _: Option<&Value>,
        _: &HarnessContext,
    ) -> Result<StoredSkillObservation, StoredExportError> {
        Err(StoredExportError::SkillPathUnavailable)
    }
    fn apply_local_trust_metadata(
        &self,
        _: &Map<String, Value>,
        _: &str,
        _: &str,
        _: Map<String, Value>,
        _: Option<&Path>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        Err(StoredExportError::SkillMetadataUnavailable)
    }
    fn _sync_summary(&self, _: &dyn StoreApi) -> Map<String, Value> {
        Map::new()
    }
}

#[cfg(test)]
#[path = "aibom_stored_export_batch_tests.rs"]
mod tests;
