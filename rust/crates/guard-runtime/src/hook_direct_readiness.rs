//! A read-only readiness probe for an already prepared workspace.

use std::path::Path;
use std::time::Instant;

use guard_policy_snapshot::WorkspaceReadinessLease;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::codex_hook_bridge_direct::STATE_DIRECTORY;
use crate::codex_hook_bridge_direct_resident::send_to_live_resident_reporting;
use crate::policy_store::PolicySnapshotStore;

const REPLY_SCHEMA: &str = "guard-hook-direct-readiness-result.v1";
#[cfg(unix)]
pub(crate) const FEATURE: &str = "hook-workspace-publication-lease-v1";
#[cfg(windows)]
pub(crate) const FEATURE: &str = "hook-workspace-publication-lease-windows-v1";

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proof {
    generation: u64,
    policy_digest: String,
    publication: String,
}

impl Proof {
    pub(crate) fn valid(&self) -> bool {
        self.generation > 0
            && WorkspaceReadinessLease::valid_publication(&self.publication)
            && self.policy_digest.len() == 64
            && self
                .policy_digest
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    guard_home: String,
    workspace: String,
    proof: Proof,
}

impl Request {
    pub(crate) fn guard_home(&self) -> &str {
        &self.guard_home
    }
}

pub(crate) fn evaluate(request: &Request, store: &PolicySnapshotStore) -> Result<Vec<u8>, String> {
    let ready = request.proof.valid()
        && crate::hook_direct::runtime_current()
        && crate::hook_direct::workspace::settled_directory(&request.workspace)
            .is_ok_and(|workspace| workspace == request.workspace)
        && store.direct_workspace_ready(
            &request.workspace,
            request.proof.generation,
            &request.proof.policy_digest,
            &request.proof.publication,
        );
    crate::resident_protocol::encode_response(&json!({"schema": REPLY_SCHEMA, "ready": ready}))
}

pub(crate) fn probe(guard_home: &Path, workspace: &str, proof: &Proof, deadline: Instant) -> bool {
    let Some(guard_home_text) = guard_home.to_str() else {
        return false;
    };
    let request = Request {
        guard_home: guard_home_text.to_owned(),
        workspace: workspace.to_owned(),
        proof: proof.clone(),
    };
    let Ok(request) =
        serde_json::to_vec(&json!({"operation": "hook_direct_readiness", "request": request}))
    else {
        return false;
    };
    let Ok(response) =
        send_to_live_resident_reporting(&guard_home.join(STATE_DIRECTORY), &request, deadline)
    else {
        return false;
    };
    let Ok(response) = serde_json::from_slice::<serde_json::Value>(&response) else {
        return false;
    };
    response["schema"] == REPLY_SCHEMA && response["ready"] == true
}
