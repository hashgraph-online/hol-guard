use std::path::Path;

use sha2::{Digest, Sha256};

use super::*;
use crate::inventory_path_redaction;
use crate::target_identities::{py_str, py_truthy};

/// Stored export redaction uses the calling CLI's working directory and home
/// rather than those of a helper process.
pub struct StoredExportRedaction<'a> {
    pub cwd: &'a Path,
}

impl RedactionApi for StoredExportRedaction<'_> {
    fn redact_local_path(&self, path: &Path, home_dir: &Path) -> String {
        inventory_path_redaction::redact_local_path(
            &path.to_string_lossy(),
            Some(home_dir),
            self.cwd,
        )
    }

    fn _redact_command_value(
        &self,
        value: &str,
        home_dir: &Path,
        workspace_dir: Option<&Path>,
    ) -> String {
        inventory_path_redaction::redact_command_value(value, home_dir, workspace_dir, self.cwd)
    }
}

fn string_or(row: &Map<String, Value>, field: &str, default: &str) -> String {
    row.get(field)
        .filter(|value| py_truthy(value))
        .map_or_else(|| default.to_owned(), py_str)
}

/// A row is complete or waiting for the existing local skill trust provider.
/// This request is private to that provider, never report output.
pub enum StoredExportRowPlan {
    Complete(Map<String, Value>),
    NeedsLocalTrust(StoredSkillTrustWork),
}

impl StoredExportRowPlan {
    /// Frame a private plan binding without exposing unfinished rows.
    pub fn bind(&self, digest: &mut Sha256) -> Result<(), StoredExportError> {
        let (tag, row, artifact) = match self {
            Self::Complete(row) => (0_u8, row, None),
            Self::NeedsLocalTrust(work) => (1_u8, &work.row, Some(&work.artifact)),
        };
        digest.update([tag]);
        for entry in std::iter::once(row).chain(artifact) {
            let bytes =
                serde_json::to_vec(entry).map_err(|_| StoredExportError::MetadataUnavailable)?;
            digest.update((bytes.len() as u64).to_be_bytes());
            digest.update(bytes);
        }
        Ok(())
    }
}

pub struct StoredSkillTrustWork {
    row: Map<String, Value>,
    artifact: Map<String, Value>,
}

impl StoredSkillTrustWork {
    pub fn artifact(&self) -> &Map<String, Value> {
        &self.artifact
    }

    pub fn base_metadata(&self) -> Map<String, Value> {
        Map::from_iter([("artifactType".into(), json!("skill_file"))])
    }

    /// Apply only redacted extensions selected by the existing extraction
    /// contract, not raw trust evidence. The pending row is consumed once.
    pub fn finish(
        mut self,
        api: &dyn ReportingApi,
        enriched: &Map<String, Value>,
    ) -> Result<Map<String, Value>, StoredExportError> {
        self.row
            .extend(api.extract_aibom_metadata_extensions(enriched)?);
        Ok(self.row)
    }
}

/// Prepare an already-authorized stored row. Existing snapshot metadata wins;
/// an absent stored-only skill is reported as absent.
pub fn prepare_stored_export_row(
    item: &Map<String, Value>,
    metadata_by_artifact: &ArtifactMetadataIndex,
    deps: &ReportingDeps<'_>,
    context: &HarnessContext,
) -> Result<StoredExportRowPlan, StoredExportError> {
    let trust_verdict = string_or(item, "last_policy_action", "unknown");
    let harness = string_or(item, "harness", "");
    let artifact_id = string_or(item, "artifact_id", "");
    let mut row = _redact_inventory_store_item(item, deps, &context.home_dir);
    row.insert("trust_verdict".into(), json!(trust_verdict));
    let observation = if item.get("artifact_type").and_then(Value::as_str) == Some("skill_file") {
        deps.api
            .observe_stored_skill_path(item.get("config_path"), context)?
    } else {
        StoredSkillObservation::NotApplicable
    };
    if let Some(extensions) = metadata_by_artifact
        .get(&(harness, artifact_id))
        .filter(|value| !value.is_empty())
    {
        row.extend(
            extensions
                .iter()
                .map(|(name, value)| (name.clone(), value.clone())),
        );
    } else {
        match observation {
            StoredSkillObservation::Present(path) => {
                let artifact = stored_skill_trust_request(&row, &path);
                return Ok(StoredExportRowPlan::NeedsLocalTrust(StoredSkillTrustWork {
                    row,
                    artifact,
                }));
            }
            StoredSkillObservation::Absent => {
                row.insert("present".into(), json!(false));
            }
            StoredSkillObservation::NotApplicable => {}
        }
    }
    Ok(StoredExportRowPlan::Complete(row))
}

/// Stored export rows in existing inventory order, with no partial result.
pub fn _artifact_rows_from_store(
    snapshots: &[GuardAgentInventorySnapshot],
    deps: &ReportingDeps<'_>,
    context: &HarnessContext,
    generated_at: &str,
) -> Result<Vec<Map<String, Value>>, StoredExportError> {
    let metadata_by_artifact = _metadata_lookup_from_snapshots(snapshots, deps)?;
    let mut artifacts = Vec::new();
    for item in deps.store.list_inventory()? {
        let row = match prepare_stored_export_row(&item, &metadata_by_artifact, deps, context)? {
            StoredExportRowPlan::Complete(row) => row,
            StoredExportRowPlan::NeedsLocalTrust(work) => {
                let enriched = deps.api.apply_local_trust_metadata(
                    work.artifact(),
                    generated_at,
                    "skill",
                    work.base_metadata(),
                    context.workspace_dir.as_deref(),
                )?;
                work.finish(deps.api, &enriched)?
            }
        };
        artifacts.push(row);
    }
    Ok(artifacts)
}

fn stored_skill_trust_request(
    row: &Map<String, Value>,
    config_path: &std::path::Path,
) -> Map<String, Value> {
    let artifact_id = string_or(row, "artifact_id", "");
    let name_fallback = if artifact_id.is_empty() {
        "skill_file"
    } else {
        &artifact_id
    };
    Map::from_iter([
        (
            "name".into(),
            json!(string_or(row, "artifact_name", name_fallback)),
        ),
        ("artifact_id".into(), json!(artifact_id)),
        ("artifact_type".into(), json!("skill_file")),
        (
            "config_path".into(),
            json!(config_path.to_string_lossy().into_owned()),
        ),
    ])
}

/// `_redact_inventory_store_item(item, *, home_dir)`
pub(super) fn _redact_inventory_store_item(
    item: &Map<String, Value>,
    deps: &ReportingDeps<'_>,
    home_dir: &std::path::Path,
) -> Map<String, Value> {
    let mut redacted = item.clone();
    if let Some(config_path) = item.get("config_path").and_then(Value::as_str) {
        if !config_path.is_empty() {
            let p = PathBuf::from(config_path);
            let redacted_path = deps.redaction.redact_local_path(&p, home_dir);
            redacted.insert("config_path".into(), json!(redacted_path));
        }
    }
    if let Some(launch_command) = item.get("launch_command").and_then(Value::as_str) {
        let redacted_cmd = deps
            .redaction
            ._redact_command_value(launch_command, home_dir, None);
        redacted.insert("launch_command".into(), json!(redacted_cmd));
    }
    redacted
}

#[cfg(test)]
#[path = "store_rows_tests.rs"]
mod tests;
