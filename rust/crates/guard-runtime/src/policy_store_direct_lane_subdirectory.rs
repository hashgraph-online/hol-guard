//! A file-less directory the current ACK already covers, admitted as the
//! daemon admits it.
//!
//! On the first hook in a directory the daemon does not wait for a publish
//! that names it: `workspace_admissible_without_overlay`
//! (`native_policy_snapshot_workspace_readiness.py`) covers the request on the
//! current ACK when the directory
//!
//! - is its own realpath and holds neither workspace overlay file, where any
//!   metadata failure other than a missing file counts as an overlay, and
//! - lies strictly under a workspace that snapshot settled, by path
//!   component, or has no ancestor that holds an overlay file.
//!
//! A workspace config reads only that directory's own overlay files, so a
//! file-less directory compiles to the home config the snapshot already
//! holds. An ancestor's overlay never applies to it either, but once that
//! ancestor settles the snapshot merges it strictest-first, so a directory
//! below an unsettled overlay still waits for it. Any other shape defers to
//! the daemon path.

use crate::hook_direct::workspace::realpath_spelling;
use crate::package_authority_config::WORKSPACE_CONFIG_FILENAMES;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const WORKSPACE_OVERLAY_READINESS_FEATURE: &str = "hook-workspace-overlay-readiness-v1";
pub(crate) const LEGACY_OVERLAY_PLAN_FEATURE: &str = "native-hook-workspace-overlay-plan-v1";
pub(crate) const OVERLAY_BINDING_FEATURE: &str = "native-hook-workspace-overlay-binding-v1";
pub(crate) const REGISTRATION_FEATURE: &str = "native-hook-workspace-registration-plan-v1";
pub(crate) const ACK_MATCH_FEATURE: &str = "native-hook-workspace-ack-match-v1";
pub(crate) const LEGACY_OVERLAY_PLAN_COMMAND: &str = "hook-workspace-overlay-plan";
const REQUEST_SCHEMA: &str = "guard-hook-workspace-overlay-readiness-request.v1";
const RESULT_SCHEMA: &str = "guard-hook-workspace-overlay-readiness-result.v1";
const REGISTRATION_PROBE_WAIT: Duration = Duration::from_millis(150);

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkspaceOverlayReadinessRequest {
    schema: String,
    request_id: String,
    workspace: String,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum WorkspaceOverlayReadiness {
    Unproven,
    DirectoryOnly,
    DirectoryAndAncestors,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum WorkspaceAckBasis {
    SettledAncestor,
    AcknowledgedSnapshot,
}

/// The publisher matches these keys against its live ACK and watcher under
/// the publication lock. Prefix lengths keep the response linear in depth.
fn overlay_binding(workspace: &str, bases: &[WorkspaceAckBasis], hint: bool) -> serde_json::Value {
    let path = Path::new(workspace);
    let ancestors: Vec<usize> = if bases.contains(&WorkspaceAckBasis::SettledAncestor) {
        path.ancestors()
            .skip(1)
            .filter_map(|parent| parent.to_str())
            .filter(|parent| !parent.is_empty() && workspace.starts_with(parent))
            .map(str::len)
            .collect()
    } else {
        Vec::new()
    };
    // A hint can defer publication but predates the publisher's first sample.
    // Only the publisher's own observation may serve as timeout evidence.
    let snapshot = bases.contains(&WorkspaceAckBasis::AcknowledgedSnapshot);
    let registration = if !snapshot && ancestors.is_empty() {
        "publish"
    } else if hint {
        "defer_until_probed"
    } else {
        "defer_and_retain"
    };
    json!({
        "workspace": workspace,
        "registration": registration,
        "snapshot": snapshot,
        "ancestor_prefix_bytes": ancestors,
        "watch_absent": WORKSPACE_CONFIG_FILENAMES.map(|name| path.join(name)),
    })
}

impl WorkspaceOverlayReadiness {
    /// Each listed basis can cover the workspace on its own. Returning all
    /// applicable bases lets the publisher check its state after the probe.
    fn reuse_with(self) -> &'static [WorkspaceAckBasis] {
        use WorkspaceAckBasis::{AcknowledgedSnapshot, SettledAncestor};
        match self {
            Self::Unproven => &[],
            Self::DirectoryOnly => &[SettledAncestor],
            Self::DirectoryAndAncestors => &[SettledAncestor, AcknowledgedSnapshot],
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyOverlayPlanRequest {
    request_id: String,
    readiness: WorkspaceOverlayReadiness,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OverlayBindingRequest {
    request_id: String,
    workspace: String,
    #[serde(default, deserialize_with = "present_reuse_with")]
    reuse_with: Option<Vec<WorkspaceAckBasis>>,
    #[serde(default)]
    readiness: Option<WorkspaceOverlayReadiness>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckMatchRequest {
    request_id: String,
    workspace: String,
    ancestor_prefix_bytes: BTreeSet<usize>,
    settled: BTreeSet<String>,
}

fn match_ack(request: AckMatchRequest) -> Result<serde_json::Value, String> {
    let path = Path::new(&request.workspace);
    if !path.is_absolute() || request.request_id.is_empty() || request.request_id.len() > 128 {
        return Err("native_workspace_overlay_readiness_invalid".to_owned());
    }
    // The live set can change while this runs. Return one exact key for
    // revalidation under the publisher lock, never a reusable boolean.
    let ancestor = path
        .ancestors()
        .skip(1)
        .filter_map(Path::to_str)
        .find(|parent| {
            request.ancestor_prefix_bytes.contains(&parent.len())
                && request.workspace.starts_with(parent)
                && request.settled.contains(*parent)
        });
    Ok(json!({
        "schema": RESULT_SCHEMA,
        "status": "ok",
        "request_id": request.request_id,
        "workspace": request.workspace,
        "ancestor": ancestor,
    }))
}

/// Translate the selected resident's observation without probing the filesystem again.
pub(crate) fn legacy_overlay_plan(input: &[u8]) -> Result<serde_json::Value, String> {
    let invalid = || "native_workspace_overlay_readiness_invalid".to_owned();
    if input.len() <= 1024 * 1024 {
        if let Ok(request) = serde_json::from_slice::<AckMatchRequest>(input) {
            return match_ack(request);
        }
    }
    if input.len() <= 64 * 1024 {
        if let Ok(request) = serde_json::from_slice::<OverlayBindingRequest>(input) {
            if request.request_id.is_empty()
                || request.request_id.len() > 128
                || !Path::new(&request.workspace).is_absolute()
            {
                return Err(invalid());
            }
            let bases = match (request.reuse_with, request.readiness) {
                (Some(bases), None) => bases,
                (None, Some(readiness)) => readiness.reuse_with().to_vec(),
                _ => return Err(invalid()),
            };
            return Ok(json!({
                "schema": RESULT_SCHEMA,
                "status": "ok",
                "request_id": request.request_id,
                "binding": overlay_binding(&request.workspace, &bases, false),
            }));
        }
    }
    if input.len() > 512 {
        return Err(invalid());
    }
    let request: LegacyOverlayPlanRequest = serde_json::from_slice(input).map_err(|_| invalid())?;
    if request.request_id.is_empty() || request.request_id.len() > 128 {
        return Err(invalid());
    }
    Ok(json!({
        "schema": RESULT_SCHEMA,
        "status": "ok",
        "request_id": request.request_id,
        "reuse_with": request.readiness.reuse_with(),
    }))
}

#[derive(Deserialize)]
struct RegistrationProbeReply {
    schema: String,
    status: String,
    request_id: String,
    #[serde(default, deserialize_with = "present_reuse_with")]
    reuse_with: Option<Vec<WorkspaceAckBasis>>,
    #[serde(default)]
    readiness: serde_json::Value,
}

fn present_reuse_with<'de, D>(deserializer: D) -> Result<Option<Vec<WorkspaceAckBasis>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::deserialize(deserializer).map(Some)
}

/// Read the publisher's overlay evidence through an already running resident.
/// The worker still applies the evidence to its current publication state and
/// observes it again before using the ACK for a deferred workspace.
pub(crate) fn probe_registration(
    guard_home: &Path,
    workspace: &str,
    deadline: Instant,
) -> Option<serde_json::Value> {
    let deadline = deadline.min(Instant::now() + REGISTRATION_PROBE_WAIT);
    if Instant::now() >= deadline || !Path::new(workspace).is_absolute() {
        return None;
    }
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).ok()?;
    let request = WorkspaceOverlayReadinessRequest {
        schema: REQUEST_SCHEMA.to_owned(),
        request_id: hex::encode(nonce),
        workspace: workspace.to_owned(),
    };
    let payload = serde_json::to_vec(&json!({
        "operation": "hook_workspace_overlay_readiness", "request": request,
    }))
    .ok()?;
    let observed_at_unix_ns = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_nanos(),
    )
    .ok()?;
    let state_base = guard_home.join(crate::codex_hook_bridge_direct::STATE_DIRECTORY);
    let reply = crate::codex_hook_bridge_direct_resident::send_to_live_resident_reporting(
        &state_base,
        &payload,
        deadline,
    )
    .ok()?;
    registration_probe_from_reply(&request, &reply, observed_at_unix_ns, deadline)
}

fn registration_probe_from_reply(
    request: &WorkspaceOverlayReadinessRequest,
    reply: &[u8],
    observed_at_unix_ns: u64,
    deadline: Instant,
) -> Option<serde_json::Value> {
    let reply: RegistrationProbeReply = serde_json::from_slice(reply).ok()?;
    let reuse_with = match reply.reuse_with {
        Some(bases) => bases,
        None => serde_json::from_value::<WorkspaceOverlayReadiness>(reply.readiness)
            .ok()?
            .reuse_with()
            .to_vec(),
    };
    (Instant::now() < deadline
        && reply.schema == RESULT_SCHEMA
        && reply.status == "ok"
        && reply.request_id == request.request_id)
        .then(|| {
            json!({
                "workspace": request.workspace,
                "observed_at_unix_ns": observed_at_unix_ns,
                "expires_at_unix_ns": observed_at_unix_ns.saturating_add(
                    u64::try_from(REGISTRATION_PROBE_WAIT.as_nanos()).unwrap_or(u64::MAX)
                ),
                "binding": overlay_binding(&request.workspace, &reuse_with, true),
                "reuse_with": reuse_with,
            })
        })
}

pub(crate) fn evaluate_workspace_overlay_readiness(
    request: &WorkspaceOverlayReadinessRequest,
) -> Result<Vec<u8>, String> {
    if request.schema != REQUEST_SCHEMA
        || request.request_id.is_empty()
        || request.request_id.len() > 128
    {
        return Err("native_workspace_overlay_readiness_invalid".to_owned());
    }
    let readiness = workspace_overlay_readiness(Path::new(&request.workspace));
    serde_json::to_vec(&json!({
        "schema": RESULT_SCHEMA,
        "status": "ok",
        "request_id": request.request_id,
        "readiness": readiness,
        "binding": overlay_binding(&request.workspace, readiness.reuse_with(), false),
        "reuse_with": readiness.reuse_with(),
    }))
    .map_err(|_| "native_workspace_overlay_readiness_encoding_failed".to_owned())
}

/// Whether `workspace` is a file-less canonical directory that is a
/// subdirectory of one of the settled `workspaces` or has no ancestor overlay.
pub(super) fn file_less_covered(workspaces: &BTreeSet<String>, workspace: &str) -> bool {
    let candidate = Path::new(workspace);
    file_less_canonical(candidate)
        && (under_settled(workspaces, candidate) || overlay_free_ancestors(candidate))
}

/// Inspect the publisher's workspace spelling, without following links or
/// caching the absence of an overlay.
fn workspace_overlay_readiness(candidate: &Path) -> WorkspaceOverlayReadiness {
    use WorkspaceOverlayReadiness::{DirectoryAndAncestors, DirectoryOnly, Unproven};

    if !candidate.is_absolute() || candidate.components().any(|part| part.as_os_str() == "..") {
        return Unproven;
    }
    // A terminal separator or dot can make symlink_metadata follow a link.
    // Strip both lexically before inspecting the candidate or its ancestors.
    let candidate: PathBuf = candidate
        .components()
        .filter(|part| part.as_os_str() != ".")
        .collect();
    if !publisher_spelling_without_links(&candidate) || !overlay_absent(&candidate) {
        return Unproven;
    }
    if overlay_free_ancestors(&candidate) {
        DirectoryAndAncestors
    } else {
        DirectoryOnly
    }
}

#[cfg(not(windows))]
fn publisher_spelling_without_links(candidate: &Path) -> bool {
    candidate
        .ancestors()
        .all(|path| match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata.is_dir() && !metadata.is_symlink(),
            // A missing leaf can be covered by the ACK. Keep walking up to check
            // the spelling and overlay entries of its existing ancestors.
            Err(error) => error.kind() == ErrorKind::NotFound,
        })
}

#[cfg(windows)]
fn publisher_spelling_without_links(candidate: &Path) -> bool {
    use crate::daemon_edge::standalone::plain_path_text;
    use std::os::windows::fs::MetadataExt;
    use std::path::Component;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let mut existing = candidate.ancestors().skip_while(|path| {
        matches!(
            std::fs::symlink_metadata(path),
            Err(error) if error.kind() == ErrorKind::NotFound
        )
    });
    let Some(first_existing) = existing.next() else {
        return false;
    };
    let Ok(resolved) = std::fs::canonicalize(first_existing) else {
        return false;
    };
    let (Some(spelled), Some(resolved)) = (first_existing.to_str(), resolved.to_str()) else {
        return false;
    };
    let spelled = plain_path_text(spelled);
    let resolved = plain_path_text(resolved);
    let mut spelled_parts = Path::new(&spelled).components();
    let mut resolved_parts = Path::new(&resolved).components();
    // Case and 8.3 aliases can legitimately change the resolved spelling.
    // A different volume or a change in depth cannot be such an alias.
    let (Some(Component::Prefix(spelled_root)), Some(Component::Prefix(resolved_root))) =
        (spelled_parts.next(), resolved_parts.next())
    else {
        return false;
    };
    let same_root = spelled_root.as_os_str().to_string_lossy().to_uppercase()
        == resolved_root.as_os_str().to_string_lossy().to_uppercase();
    same_root
        && spelled_parts.count() == resolved_parts.count()
        && std::iter::once(first_existing).chain(existing).all(|path| {
            std::fs::symlink_metadata(path).is_ok_and(|metadata| {
                metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            })
        })
}

/// `any(candidate != parent and candidate.is_relative_to(parent))`: a strict
/// ancestor by path component, never by string prefix.
fn under_settled(workspaces: &BTreeSet<String>, candidate: &Path) -> bool {
    candidate.is_absolute()
        && candidate.ancestors().skip(1).any(|parent| {
            parent
                .to_str()
                .is_some_and(|parent| workspaces.contains(parent))
        })
}

/// The candidate is its own realpath, byte for byte, and every overlay file
/// name is absent. The realpath is spelled the way the lane settles a
/// workspace, so a Windows drive path is not rejected for lacking the `\\?\`
/// prefix `canonicalize` adds.
fn file_less_canonical(candidate: &Path) -> bool {
    let Ok(real) = std::fs::canonicalize(candidate) else {
        return false;
    };
    if realpath_spelling(candidate, real).as_os_str() != candidate.as_os_str() {
        return false;
    }
    overlay_absent(candidate)
}

/// No strict ancestor of the canonical candidate holds an overlay file.
fn overlay_free_ancestors(candidate: &Path) -> bool {
    candidate.is_absolute() && candidate.ancestors().skip(1).all(overlay_absent)
}

/// Every overlay file name is absent from `directory`.
pub(crate) fn overlay_absent(directory: &Path) -> bool {
    WORKSPACE_CONFIG_FILENAMES.iter().all(|name| {
        matches!(
            std::fs::symlink_metadata(directory.join(name)),
            Err(error) if error.kind() == ErrorKind::NotFound
        )
    })
}

#[cfg(all(test, unix))]
#[path = "policy_store_direct_lane_subdirectory_tests.rs"]
mod tests;

#[cfg(all(test, windows))]
#[path = "policy_store_direct_lane_subdirectory_windows_tests.rs"]
mod windows_tests;
