use std::path::Path;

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

/// `_artifact_rows_from_store(store, snapshots, *, context, generated_at)`
pub fn _artifact_rows_from_store(
    snapshots: &[GuardAgentInventorySnapshot],
    deps: &ReportingDeps<'_>,
    context: &HarnessContext,
    generated_at: &str,
) -> Result<Vec<Map<String, Value>>, StoredExportError> {
    let metadata_by_artifact = _metadata_lookup_from_snapshots(snapshots, deps)?;
    let mut artifacts = Vec::new();
    for item in deps.store.list_inventory()? {
        let trust_verdict = string_or(&item, "last_policy_action", "unknown");
        let harness = string_or(&item, "harness", "");
        let artifact_id = string_or(&item, "artifact_id", "");
        let mut row = _redact_inventory_store_item(&item, deps, &context.home_dir);
        row.insert("trust_verdict".into(), json!(trust_verdict));
        let mut extensions = metadata_by_artifact.get(&(harness, artifact_id)).cloned();
        let observation = if item.get("artifact_type").and_then(Value::as_str) == Some("skill_file")
        {
            deps.api
                .observe_stored_skill_path(item.get("config_path"), context)?
        } else {
            StoredSkillObservation::NotApplicable
        };
        if extensions.as_ref().is_none_or(Map::is_empty) {
            extensions = match observation {
                StoredSkillObservation::Present(path) => {
                    let ext = _store_only_artifact_metadata_extensions(
                        &row,
                        deps,
                        context,
                        generated_at,
                        &path,
                    )?;
                    (!ext.is_empty()).then_some(ext)
                }
                StoredSkillObservation::Absent => {
                    row.insert("present".into(), json!(false));
                    None
                }
                StoredSkillObservation::NotApplicable => None,
            };
        }
        if let Some(ext) = extensions {
            for (k, v) in ext {
                row.insert(k, v);
            }
        }
        artifacts.push(row);
    }
    Ok(artifacts)
}

/// Build metadata for a stored skill after the caller has observed that its path exists.
pub(super) fn _store_only_artifact_metadata_extensions(
    row: &Map<String, Value>,
    deps: &ReportingDeps<'_>,
    context: &HarnessContext,
    generated_at: &str,
    config_path: &std::path::Path,
) -> Result<Map<String, Value>, StoredExportError> {
    let artifact_type = row
        .get("artifact_type")
        .and_then(Value::as_str)
        .unwrap_or("");
    if artifact_type != "skill_file" {
        return Ok(Map::new());
    }
    let mut artifact = Map::new();
    let artifact_id = string_or(row, "artifact_id", "");
    let name_fallback = if artifact_id.is_empty() {
        "skill_file"
    } else {
        &artifact_id
    };
    artifact.insert(
        "name".into(),
        json!(string_or(row, "artifact_name", name_fallback)),
    );
    artifact.insert("artifact_id".into(), json!(artifact_id));
    artifact.insert("artifact_type".into(), json!(artifact_type));
    artifact.insert(
        "config_path".into(),
        json!(config_path.to_string_lossy().into_owned()),
    );
    let mut metadata = Map::new();
    metadata.insert("artifactType".into(), json!(artifact_type));
    let enriched = deps.api.apply_local_trust_metadata(
        &artifact,
        generated_at,
        "skill",
        metadata,
        context.workspace_dir.as_deref(),
    )?;
    deps.api.extract_aibom_metadata_extensions(&enriched)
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
