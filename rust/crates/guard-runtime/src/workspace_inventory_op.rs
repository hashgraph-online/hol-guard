//! `WorkspaceInventory` — resident op owning the workspace audit inventory
//! that `local_supply_chain.py` used to derive in Python: manifest and lockfile
//! discovery, the dependency inventory (manifests, lockfiles, SBOMs), the
//! before/after manifest diff and the lockfile warnings. The caller supplies
//! only the workspace paths; every derived field is decided here.

use std::path::Path;

use guard_command::package_manifest_diff::parse_manifest_dependency_changes;
use guard_command::workspace_inventory::{
    dependency_name, inventory_from_sbom_payload, merge_inventory_item, DirectDependencies,
    InventoryMap, ECOSYSTEM_BY_LOCKFILE, ECOSYSTEM_BY_MANIFEST,
};
use guard_contracts::{
    SupplyChainEvalResultV1, WorkspaceInventoryRequestV1, PACKAGE_AUTHORITY_REQUEST_SCHEMA,
    PACKAGE_AUTHORITY_RESULT_SCHEMA,
};
use serde_json::{json, Value};

use crate::package_authority_op::request_digest;
use crate::workspace_inventory_dependencies::{
    item, merge_dependencies, DependencyReader, MANIFEST_BYTE_LIMIT, MANIFEST_DEADLINE_MS,
};
use crate::workspace_inventory_files::{
    basename, expanduser, read_sbom_text, read_text, resolve_sbom_paths, workspace_files,
};
use crate::workspace_scan_targets::{scan_target, scan_targets, target_for_spec};

fn invalid() -> String {
    "native_workspace_inventory_invalid".to_owned()
}

/// `_workspace_inventory_from_paths`.
fn inventory_from_paths(
    reader: &mut DependencyReader<'_>,
    manifest_paths: &[String],
    lockfile_paths: &[String],
) -> InventoryMap {
    let mut inventory = InventoryMap::new();
    let mut direct = DirectDependencies::default();
    for path in manifest_paths {
        if let Some(ecosystem) = ECOSYSTEM_BY_MANIFEST.get(basename(path)) {
            merge_dependencies(&mut inventory, reader, path, ecosystem, true, &mut direct);
        }
    }
    for path in lockfile_paths {
        if let Some(ecosystem) = ECOSYSTEM_BY_LOCKFILE.get(basename(path)) {
            merge_dependencies(&mut inventory, reader, path, ecosystem, false, &mut direct);
        }
    }
    for (ecosystem, package_name, range) in direct.unresolved() {
        let (namespace, name) = dependency_name(ecosystem, package_name);
        merge_inventory_item(
            &mut inventory,
            &item(ecosystem, namespace, name, true, range, None),
        );
    }
    inventory.lead_with(direct.listed_keys());
    inventory
}

fn merge_sboms(inventory: &mut InventoryMap, workspace_dir: &str, sbom_paths: &[String]) {
    for sbom_path in sbom_paths {
        let Some(text) = read_sbom_text(&Path::new(workspace_dir).join(sbom_path)) else {
            continue;
        };
        let Ok(payload) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let Ok(items) = inventory_from_sbom_payload(&payload) else {
            continue;
        };
        for parsed in &items {
            merge_inventory_item(inventory, parsed);
        }
    }
}

/// `_workspace_diff_audit_inventory`: the inventory of dependencies changed
/// between the two workspaces plus the change summary.
fn diff_inventory(
    before_dir: &str,
    after_dir: &str,
    manifest_paths: &[String],
    lockfile_paths: &[String],
) -> Result<(InventoryMap, Value), String> {
    let mut inventory = InventoryMap::new();
    let mut changed_paths: Vec<String> = Vec::new();
    let mut changed_packages: Vec<String> = Vec::new();
    for relative in manifest_paths.iter().chain(lockfile_paths) {
        let before = read_existing(&Path::new(before_dir).join(relative))?;
        let after = read_existing(&Path::new(after_dir).join(relative))?;
        if before.is_none() && after.is_none() {
            continue;
        }
        let result = parse_manifest_dependency_changes(
            relative,
            before.as_deref(),
            after.as_deref(),
            MANIFEST_BYTE_LIMIT,
            MANIFEST_DEADLINE_MS,
        );
        if result.changes.is_empty() {
            continue;
        }
        changed_paths.push(relative.clone());
        let name = basename(relative);
        let direct = ECOSYSTEM_BY_MANIFEST.contains_key(name);
        let Some(ecosystem) = ECOSYSTEM_BY_MANIFEST
            .get(name)
            .or_else(|| ECOSYSTEM_BY_LOCKFILE.get(name))
        else {
            continue;
        };
        for change in &result.changes {
            let Some(after_value) = &change.after else {
                continue;
            };
            let (namespace, package) = dependency_name(ecosystem, &change.package_name);
            changed_packages.push(change.package_name.clone());
            let (range, version) = if direct {
                (Some(after_value.clone()), None)
            } else {
                (None, Some(after_value.clone()))
            };
            merge_inventory_item(
                &mut inventory,
                &item(ecosystem, namespace, package, direct, range, version),
            );
        }
    }
    changed_packages.sort();
    changed_packages.dedup();
    let summary = json!({
        "changed_package_count": changed_packages.len(),
        "changed_paths": changed_paths,
    });
    Ok((inventory, summary))
}

/// `path.read_text() if path.exists() else None`; an unreadable existing file
/// fails the request instead of being treated as absent.
fn read_existing(path: &Path) -> Result<Option<String>, String> {
    if !path.exists() {
        return Ok(None);
    }
    read_text(path).map(Some).ok_or_else(invalid)
}

/// `_audit_lockfile_warnings`.
fn lockfile_warnings(
    reader: &mut DependencyReader<'_>,
    workspace: &Path,
    lockfiles: &[String],
) -> Vec<Value> {
    let mut warnings = Vec::new();
    for path in lockfiles {
        let name = basename(path);
        if !workspace.join(path).exists() {
            continue;
        }
        let warning =
            |code: &str, message: String| json!({"code": code, "message": message, "path": path});
        if name == "bun.lockb" {
            warnings.push(warning(
                "bun_lockfile_binary_fallback",
                "Guard detected bun.lockb but Bun stores it as a binary lockfile, so audit fell back to manifest-only monitoring.".to_owned(),
            ));
            continue;
        }
        if !ECOSYSTEM_BY_LOCKFILE.contains_key(name) {
            continue;
        }
        match reader.parsed(path) {
            None => warnings.push(warning(
                "lockfile_unreadable",
                format!("Guard could not read {name} for workspace audit."),
            )),
            Some(false) => warnings.push(warning(
                "lockfile_parse_warning",
                format!("Guard could not parse {name} for workspace audit."),
            )),
            Some(true) => {}
        }
    }
    warnings
}

/// Largest serialized inventory slice per reply. The resident reply is capped
/// at 2 MiB, so the slice leaves room for the paths, diff and warnings.
const INVENTORY_PAGE_BYTES: usize = 1_048_576;

fn snapshot_digest(material: &Value) -> Result<String, String> {
    let mut bytes = Vec::new();
    crate::context_digest_json::write_canonical_json_with_limit(material, &mut bytes, usize::MAX)
        .map_err(|_| invalid())?;
    Ok(format!(
        "sha256:{}",
        guard_policy_snapshot::digest_bytes(&bytes)
    ))
}

/// One page of inventory items (or scan targets) starting at `offset` plus the
/// offset of the next page, or `None` when the page reaches the end. A single
/// item that cannot fit in a resident reply is an error. It is not omitted, and
/// an offset past the inventory is not reported as an empty success.
fn page_values(items: &[Value], offset: usize) -> Result<(Vec<Value>, Option<usize>), String> {
    let total = items.len();
    if offset > total || (offset == total && total > 0) {
        return Err(invalid());
    }
    let mut page = Vec::new();
    let mut bytes = 0usize;
    let mut index = offset;
    for entry in items.iter().skip(offset) {
        let encoded = serde_json::to_vec(entry).map_err(|_| invalid())?;
        if encoded.len() >= crate::MAX_NATIVE_RESPONSE_BYTES {
            return Err("workspace_inventory_exceeds_resident_response".to_owned());
        }
        let size = encoded.len() + 1;
        if !page.is_empty() && bytes + size > INVENTORY_PAGE_BYTES {
            break;
        }
        bytes += size;
        page.push(entry.clone());
        index += 1;
    }
    Ok((page, (index < total).then_some(index)))
}

/// The existing audit artifact budget counts compact CPython ASCII JSON for
/// each complete target, without an extra comma between those measured rows.
const AUDIT_TARGET_PAGE_BYTES: usize = 512 * 1024;
const TARGET_EXCEEDS_AUDIT_BOUND: &str = "workspace_inventory_target_exceeds_request_bound";

fn audit_target_values(
    items: &[Value],
    offset: usize,
    limit: usize,
    project: impl Fn(&Value) -> Result<Value, String>,
) -> Result<(Vec<Value>, Option<usize>), String> {
    if offset > items.len() || (offset == items.len() && offset != 0) {
        return Err(invalid());
    }
    let mut encoded = Vec::new();
    let mut page = Vec::new();
    let mut end = offset;
    let mut bytes = 0;
    for item in items.iter().skip(offset) {
        let target = project(item)?;
        encoded.clear();
        guard_contracts::write_canonical_json_with_limit(
            &target,
            &mut encoded,
            limit,
            TARGET_EXCEEDS_AUDIT_BOUND,
        )?;
        if encoded.len() > limit {
            return Err(TARGET_EXCEEDS_AUDIT_BOUND.to_owned());
        }
        if end != offset && encoded.len() > limit - bytes {
            break;
        }
        bytes += encoded.len();
        page.push(target);
        end += 1;
    }
    Ok((page, (end < items.len()).then_some(end)))
}

/// Largest explicit package target a reply carries. The target repeats the
/// spec several times, so an oversized spec is refused before the reply is built
/// rather than failing at response encoding.
const PACKAGE_TARGET_MAX_BYTES: usize = 262_144;

fn package_target(request: &WorkspaceInventoryRequestV1) -> Result<Value, String> {
    let Some(package) = request.package_spec.as_ref() else {
        return Ok(Value::Null);
    };
    let target = target_for_spec(&package.ecosystem, &package.spec).to_execution_dict();
    let encoded = serde_json::to_vec(&target).map_err(|_| invalid())?;
    if encoded.len() > PACKAGE_TARGET_MAX_BYTES {
        return Err("workspace_inventory_exceeds_resident_response".to_owned());
    }
    Ok(target)
}

/// The full inventory of one workspace and the digest that pins it. Page 1
/// of the inventory op and the Cloud audit payload both derive it, so the
/// payload can be checked against the exact snapshot the caller reported.
pub(crate) struct InventorySnapshot {
    pub(crate) manifest_paths: Vec<String>,
    pub(crate) lockfile_paths: Vec<String>,
    pub(crate) sbom_paths: Vec<String>,
    pub(crate) items: Vec<Value>,
    pub(crate) diff: Value,
    pub(crate) warnings: Vec<Value>,
    pub(crate) digest: String,
}

pub(crate) fn inventory_snapshot(
    after_dir: &str,
    before_dir: Option<&str>,
    requested_sbom_paths: &[String],
    include_lockfile_warnings: bool,
) -> Result<InventorySnapshot, String> {
    let (manifest_paths, lockfile_paths) = workspace_files(after_dir);
    let sbom_paths = resolve_sbom_paths(after_dir, requested_sbom_paths);
    let workspace = expanduser(after_dir);
    let mut reader = DependencyReader::new(&workspace);
    let (mut inventory, diff) = match before_dir {
        Some(before_dir) => {
            let (map, summary) =
                diff_inventory(before_dir, after_dir, &manifest_paths, &lockfile_paths)?;
            (map, summary)
        }
        None => (
            inventory_from_paths(&mut reader, &manifest_paths, &lockfile_paths),
            Value::Null,
        ),
    };
    merge_sboms(&mut inventory, after_dir, &sbom_paths);
    let warnings = if include_lockfile_warnings {
        lockfile_warnings(&mut reader, &workspace, &lockfile_paths)
    } else {
        Vec::new()
    };
    let items: Vec<Value> = inventory
        .into_values()
        .into_iter()
        .map(Value::Object)
        .collect();
    let digest = snapshot_digest(&json!({
        "manifest_paths": manifest_paths,
        "lockfile_paths": lockfile_paths,
        "sbom_paths": sbom_paths,
        "inventory": items,
        "diff": diff,
        "lockfile_warnings": warnings,
    }))?;
    Ok(InventorySnapshot {
        manifest_paths,
        lockfile_paths,
        sbom_paths,
        items,
        diff,
        warnings,
        digest,
    })
}

fn inventory_payload(
    request: &WorkspaceInventoryRequestV1,
    audit_chunk: bool,
) -> Result<Value, String> {
    if audit_chunk
        && (!request.targets_only || request.files_only || request.package_spec.is_some())
    {
        return Err(invalid());
    }
    let after_dir = request.workspace_dir.as_str();
    let package_target = package_target(request)?;
    if request.files_only {
        if request.inventory_offset > 0 {
            return Err(invalid());
        }
        let (manifest_paths, lockfile_paths) = workspace_files(after_dir);
        let digest = snapshot_digest(&json!({
            "manifest_paths": manifest_paths,
            "lockfile_paths": lockfile_paths,
            "sbom_paths": [],
            "inventory": [],
            "diff": null,
            "lockfile_warnings": [],
        }))?;
        return Ok(json!({
            "manifest_paths": manifest_paths,
            "lockfile_paths": lockfile_paths,
            "sbom_paths": [],
            "inventory": [],
            "inventory_digest": digest,
            "next_offset": null,
            "diff": null,
            "lockfile_warnings": [],
            "scan_targets": [],
            "package_target": package_target,
        }));
    }
    let InventorySnapshot {
        manifest_paths,
        lockfile_paths,
        sbom_paths,
        items,
        diff,
        warnings,
        digest,
    } = inventory_snapshot(
        after_dir,
        request.before_workspace_dir.as_deref(),
        &request.sbom_paths,
        request.include_lockfile_warnings,
    )?;
    if request.inventory_offset > 0 && request.inventory_digest.as_deref() != Some(digest.as_str())
    {
        return Err(invalid());
    }
    let (inventory, targets, next_offset) = if request.targets_only {
        let result = if audit_chunk {
            audit_target_values(
                &items,
                request.inventory_offset,
                AUDIT_TARGET_PAGE_BYTES,
                scan_target,
            )
        } else {
            page_values(&scan_targets(&items)?, request.inventory_offset)
        };
        let (targets, next_offset) = match result {
            Err(error) if audit_chunk && error == TARGET_EXCEEDS_AUDIT_BOUND => {
                // Carry the exact old public refusal across the authenticated
                // envelope without sending any part of the refused target.
                return Ok(json!({"target_bound_exceeded": true}));
            }
            other => other?,
        };
        (Vec::new(), targets, next_offset)
    } else {
        let (page, next_offset) = page_values(&items, request.inventory_offset)?;
        (page, Vec::new(), next_offset)
    };
    Ok(json!({
        "manifest_paths": manifest_paths,
        "lockfile_paths": lockfile_paths,
        "sbom_paths": sbom_paths,
        "inventory": inventory,
        "inventory_digest": digest,
        "next_offset": next_offset,
        "diff": diff,
        "lockfile_warnings": warnings,
        "scan_targets": targets,
        "package_target": package_target,
    }))
}

pub(crate) fn evaluate_workspace_inventory(
    request: &WorkspaceInventoryRequestV1,
) -> Result<Vec<u8>, String> {
    evaluate_inventory_mode(request, false)
}

pub(crate) fn evaluate_workspace_audit_target_chunk(
    request: &WorkspaceInventoryRequestV1,
) -> Result<Vec<u8>, String> {
    evaluate_inventory_mode(request, true)
}

fn evaluate_inventory_mode(
    request: &WorkspaceInventoryRequestV1,
    audit_chunk: bool,
) -> Result<Vec<u8>, String> {
    let request_sha256 = request_digest(request)?;
    if request.schema != PACKAGE_AUTHORITY_REQUEST_SCHEMA {
        return Err("native_workspace_inventory_schema_mismatch".to_owned());
    }
    if request.request_id.is_empty()
        || request.guard_home.is_empty()
        || request.workspace_dir.is_empty()
        || !expanduser(&request.workspace_dir).is_absolute()
        || request
            .before_workspace_dir
            .as_deref()
            .is_some_and(|path| !expanduser(path).is_absolute())
    {
        return Err(invalid());
    }
    crate::encode_response(&SupplyChainEvalResultV1 {
        schema: PACKAGE_AUTHORITY_RESULT_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        request_sha256,
        status: "ok".to_owned(),
        code: "ok".to_owned(),
        payload: Some(inventory_payload(request, audit_chunk)?),
    })
}

#[cfg(test)]
#[path = "workspace_inventory_op_tests.rs"]
mod tests;
