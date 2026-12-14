//! `propose_contained_roots`: queue a review for each folder outside the
//! workspace that a failed contained run named.
//!
//! The workspace sink sends the folders after a contained run fails with
//! contained entry on. The sink runs in the agent's shell, so nothing it
//! sends is trusted: every folder is checked again here
//! (`contained_root_grant::admitted`), and the approval link and the source a
//! row is bound to come from the daemon's published binding, never from the
//! request. Without a binding nothing is queued. The agent never waits on a
//! proposal; it is a review the user can allow later.

use std::path::Path;

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::contained_root_grant::{admitted, artifact_id, proposal_request, MAX_ROOTS};
use crate::guard_store_approval_write::add_request;
use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};

pub(crate) const METHOD: &str = "propose_contained_roots";
const INVALID: StoreError = StoreError::Invalid("contained_root_proposal_invalid");
const UNBOUND: StoreError = StoreError::Invalid("contained_root_proposal_unbound");
const MAX_HARNESS_BYTES: usize = 64;

/// The method as the resident runs it, with the binding the daemon
/// published.
pub(crate) fn propose(
    connection: &Connection,
    guard_home: &str,
    args: &Args,
    owner: Option<&crate::policy_store::PolicySnapshotStore>,
) -> StoreResult<Value> {
    let binding = owner
        .and_then(|owner| owner.admit_direct_binding().ok())
        .ok_or(UNBOUND)?;
    let review = &binding.review;
    let (Some(origin), Some(source)) = (
        review.approval_center_origin.as_deref(),
        review.review_oauth_source.as_deref(),
    ) else {
        return Err(UNBOUND);
    };
    queue(connection, guard_home, source, origin, args)
}

/// Queue one review for each admitted folder: the stored request ids, in
/// order. A folder already pending for the same workspace keeps its request.
pub(crate) fn queue(
    connection: &Connection,
    guard_home: &str,
    source: &str,
    origin: &str,
    args: &Args,
) -> StoreResult<Value> {
    let harness = args.str("harness")?;
    if harness.is_empty()
        || harness.len() > MAX_HARNESS_BYTES
        || !harness
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(INVALID);
    }
    let (workspace, home) = (args.str("workspace")?, args.str("home")?);
    let now = args.str("now")?;
    let Some(Value::Array(roots)) = args.raw("roots") else {
        return Err(INVALID);
    };
    let listed = roots.len();
    if listed > MAX_ROOTS || !Path::new(workspace).is_absolute() {
        return Err(INVALID);
    }
    let roots: Vec<&str> = roots.iter().filter_map(Value::as_str).collect();
    if roots.len() != listed {
        return Err(INVALID);
    }
    let (workspace_path, home_path) = (Path::new(workspace), Path::new(home));
    let guard_home_path = Path::new(guard_home);
    let mut request_ids = Vec::new();
    for root in roots {
        let Some(root) = admitted(root, workspace_path, home_path, guard_home_path) else {
            continue;
        };
        // A folder the user already allowed or blocked is not asked about
        // again while that answer lasts; an Allow once that has expired no
        // longer grants the folder, so it may be asked about once more.
        if decided(
            connection,
            harness,
            &artifact_id(harness, workspace, &root),
            now,
        )? {
            continue;
        }
        let request_id = new_request_id()?;
        let request = proposal_request(harness, workspace, &root, home_path, &request_id, origin);
        request_ids.push(add_request(connection, source, Some(&request), now, None)?);
    }
    Ok(json!({ "request_ids": request_ids }))
}

/// Whether a decision that has not expired at `now` is saved for the
/// folder's artifact.
fn decided(
    connection: &Connection,
    harness: &str,
    artifact_id: &str,
    now: &str,
) -> StoreResult<bool> {
    Ok(connection.query_row(
        "select exists(select 1 from policy_decisions where harness in (?1, '*') \
         and scope = 'artifact' and artifact_id = ?2 \
         and (expires_at is null or julianday(expires_at) > julianday(?3)))",
        rusqlite::params![harness, artifact_id, now],
        |row| row.get::<_, bool>(0),
    )?)
}

/// `uuid.uuid4().hex`, as every queued request id is.
fn new_request_id() -> StoreResult<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| StoreError::Invalid("contained_root_random_failed"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(hex::encode(bytes))
}

#[cfg(test)]
#[path = "guard_store_contained_root_tests.rs"]
mod tests;
