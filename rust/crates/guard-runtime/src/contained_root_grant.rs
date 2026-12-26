//! Root grants: folders outside the workspace a contained run may read
//! because the user allowed them.
//!
//! A contained command that names a folder under the home directory meets an
//! ordinary read error there, because the box never shows the home directory.
//! When such a run fails, the sink asks the resident to queue a root
//! proposal for each folder it named: a review offering Allow once and Always
//! allow, which the agent never waits on. An allow the approval gate saves
//! for a proposal is a grant bound to the workspace and the folder, under an
//! artifact id that names both. The resident lists the folders those allows
//! cover in the receipt it gives the sink, and the sandbox profile checks
//! each folder again before it becomes a read-only root.
//!
//! Only read roots are proposed. A write root waits for the write journal,
//! because every write a box makes must be restorable from it.

use std::path::{Path, PathBuf};

use guard_command::contained_prompt_reads;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The artifact family of a root grant. It is not the file-read family, so
/// an allow covers this folder for this workspace and never widens into a
/// workspace-wide file-read approval.
pub(crate) const FAMILY: &str = "contained-root";
/// The receipt field the resident lists granted folders in.
pub(crate) const ROOTS_FIELD: &str = "contained_read_roots";
/// Folders proposed or granted for one command, at most.
pub(crate) const MAX_ROOTS: usize = guard_command::contained_prompt_reads::MAX_APPROVED_ROOTS;
const ID_DOMAIN: &[u8] = b"hol-guard.contained-root.v1";
const HASH_DOMAIN: &[u8] = b"hol-guard.contained-root-hash.v1";

/// The folders under the home directory, outside the workspace, that
/// `command` names and a box could be granted: each named path's folder, or
/// the path itself when it is a folder, passing the prompt-read rules, in
/// order, without repeats, at most [`MAX_ROOTS`].
pub(crate) fn candidates(
    command: &str,
    workspace: &Path,
    home: &Path,
    guard_home: &Path,
) -> Vec<String> {
    let Ok(home_root) = home.canonicalize() else {
        return Vec::new();
    };
    let mut roots: Vec<String> = Vec::new();
    for named in contained_prompt_reads::roots_in(command, workspace, Some(home), Some(guard_home))
    {
        let Some(folder) = folder_of(&named, workspace, home, guard_home) else {
            continue;
        };
        if !folder.starts_with(&home_root) {
            continue;
        }
        let Some(text) = folder.to_str().map(str::to_owned) else {
            continue;
        };
        if !roots.contains(&text) {
            roots.push(text);
        }
        if roots.len() == MAX_ROOTS {
            break;
        }
    }
    roots
}

/// `root` as a folder a box may be granted, by its canonical form: a folder
/// under the home directory, outside the workspace, that passes the
/// prompt-read rules and is already written canonically. The resident checks
/// every folder the sink proposes or a receipt grants this way.
pub(crate) fn admitted(
    root: &str,
    workspace: &Path,
    home: &Path,
    guard_home: &Path,
) -> Option<String> {
    let home_root = home.canonicalize().ok()?;
    let path = Path::new(root);
    let folder = contained_prompt_reads::admissible(path, workspace, Some(home), Some(guard_home))?;
    (folder.as_path() == path && folder.is_dir() && folder.starts_with(&home_root))
        .then(|| root.to_owned())
}

/// `path` when it is a folder, else its parent, when that still passes the
/// prompt-read rules.
fn folder_of(path: &Path, workspace: &Path, home: &Path, guard_home: &Path) -> Option<PathBuf> {
    let folder = if path.is_dir() { path } else { path.parent()? };
    contained_prompt_reads::admissible(folder, workspace, Some(home), Some(guard_home))
}

fn digest(domain: &[u8], parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for part in parts {
        hasher.update([0]);
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn canonical_text(path: &str) -> String {
    Path::new(path)
        .canonicalize()
        .ok()
        .and_then(|path| path.to_str().map(str::to_owned))
        .unwrap_or_else(|| path.to_owned())
}

/// The artifact id a grant of `root` for `workspace` is saved under.
pub(crate) fn artifact_id(harness: &str, workspace: &str, root: &str) -> String {
    let workspace = canonical_text(workspace);
    format!(
        "{harness}:{FAMILY}:{}",
        digest(ID_DOMAIN, &[&workspace, root])
    )
}

/// The artifact hash of a root proposal: the folder's own digest.
pub(crate) fn artifact_hash(workspace: &str, root: &str) -> String {
    let workspace = canonical_text(workspace);
    format!("{FAMILY}-v1:{}", digest(HASH_DOMAIN, &[&workspace, root]))
}

/// Whether `artifact_id` and `artifact_hash` have the shape a root proposal
/// queued for `harness` gives them. Such a review may save Always allow: the
/// saved row is bound to the workspace and the folder by both digests, and a
/// box reads the folder only when the resident recomputes the same id and
/// hash for a folder it admits again.
pub(crate) fn proposal_shaped(harness: &str, artifact_id: &str, artifact_hash: &str) -> bool {
    let digest_shaped = |text: &str| {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let id_digest = artifact_id
        .strip_prefix(harness)
        .and_then(|rest| rest.strip_prefix(':'))
        .and_then(|rest| rest.strip_prefix(FAMILY))
        .and_then(|rest| rest.strip_prefix(':'));
    let hash_digest = artifact_hash
        .strip_prefix(FAMILY)
        .and_then(|rest| rest.strip_prefix("-v1:"));
    !harness.is_empty()
        && !harness.contains(':')
        && id_digest.is_some_and(digest_shaped)
        && hash_digest.is_some_and(digest_shaped)
}

/// Shown for `root`: under the home directory it starts with `~/`.
fn display(root: &str, home: &Path) -> String {
    let home = home
        .canonicalize()
        .ok()
        .and_then(|home| home.to_str().map(str::to_owned));
    match home.as_deref().and_then(|home| root.strip_prefix(home)) {
        Some(rest) if rest.starts_with('/') => format!("~{rest}"),
        _ => root.to_owned(),
    }
}

/// The approval request a root proposal queues: a file-read review of the
/// folder, offered at artifact scope only.
pub(crate) fn proposal_request(
    harness: &str,
    workspace: &str,
    root: &str,
    home: &Path,
    request_id: &str,
    approval_center: &str,
) -> Value {
    let shown = display(root, home);
    json!({
        "request_id": request_id,
        "harness": harness,
        "artifact_id": artifact_id(harness, workspace, root),
        "artifact_name": shown,
        "artifact_hash": artifact_hash(workspace, root),
        "artifact_type": "file_read_request",
        "artifact_label": "Folder outside the workspace",
        "policy_action": "review",
        "recommended_scope": "artifact",
        "changed_fields": ["contained_read_root"],
        "source_scope": "workspace",
        "config_path": workspace,
        "workspace": workspace,
        "review_command": format!("hol-guard approvals approve {request_id}"),
        "approval_url": format!(
            "{}/requests/{request_id}",
            approval_center.trim_end_matches('/')
        ),
        "launch_target": root,
        "risk_summary": format!(
            "A sandboxed command named {shown} and then failed. The folder is outside the workspace, so sandboxed commands cannot read it yet."
        ),
        "why_now": "Allow it to let sandboxed commands in this workspace read this folder.",
        "trigger_summary": "A sandboxed command named a folder outside the workspace.",
    })
}

/// The folders `receipt` lists as granted, when it lists them well; a
/// malformed list grants nothing.
pub(crate) fn granted_in(receipt: &serde_json::Map<String, Value>) -> Vec<String> {
    let Some(Value::Array(listed)) = receipt.get(ROOTS_FIELD) else {
        return Vec::new();
    };
    let roots: Vec<String> = listed
        .iter()
        .filter_map(Value::as_str)
        .filter(|root| root.starts_with('/'))
        .map(str::to_owned)
        .collect();
    if roots.len() != listed.len() || roots.len() > MAX_ROOTS {
        return Vec::new();
    }
    roots
}

#[cfg(test)]
#[path = "contained_root_grant_tests.rs"]
mod tests;
