//! Bind a successful workspace prepare to the exact library child that answered.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{residents, ReadConfig, Resident};
use crate::hook_direct_readiness::{self, Proof};

const MAX_WORKSPACE_PROOFS: usize = 64;
const PROBE_WAIT: Duration = Duration::from_millis(100);
pub(in crate::daemon_edge) const PROOF_VERSION: u64 = 1;

pub(super) fn record(resident: &Resident, workspace: &str, result: Option<&Value>) {
    let proof = result.and_then(proof_from_reply);
    let Ok(mut workspaces) = resident.workspace_readiness.try_lock() else {
        return;
    };
    let Some(proof) = proof else {
        workspaces.remove(workspace);
        return;
    };
    if workspaces.len() >= MAX_WORKSPACE_PROOFS {
        workspaces.clear();
    }
    workspaces.insert(workspace.to_owned(), proof);
}

fn proof_from_reply(reply: &Value) -> Option<Proof> {
    if !crate::daemon_edge::workspace_preparation::ready(reply.as_object()?) {
        return None;
    }
    let proof: Proof = serde_json::from_value(reply.get("direct_lane_proof")?.clone()).ok()?;
    proof.valid().then_some(proof)
}

pub(in crate::daemon_edge) fn workspace_ready(
    config: &ReadConfig,
    workspace: &str,
    deadline: Instant,
) -> bool {
    check_workspace(config, workspace, |proof| {
        let probe_deadline = deadline.min(Instant::now() + PROBE_WAIT);
        hook_direct_readiness::probe(config.guard_home(), workspace, proof, probe_deadline)
            && Instant::now() < probe_deadline
    })
}

fn check_workspace(
    config: &ReadConfig,
    workspace: &str,
    probe: impl FnOnce(&Proof) -> bool,
) -> bool {
    let Some((_, guard_home, _)) = config.cli() else {
        return false;
    };
    let Some(resident) = current_resident(guard_home) else {
        return false;
    };
    let Some(proof) = current_proof(&resident, workspace) else {
        return false;
    };
    if !live_child(&resident) || !probe(&proof) {
        return false;
    }
    residents().try_lock().is_ok_and(|residents| {
        residents.get(guard_home).is_some_and(|current| {
            Arc::ptr_eq(&resident, current)
                && current_proof(current, workspace).as_ref() == Some(&proof)
                && live_child(current)
        })
    })
}

fn current_resident(guard_home: &str) -> Option<Arc<Resident>> {
    residents().try_lock().ok()?.get(guard_home).cloned()
}

fn current_proof(resident: &Resident, workspace: &str) -> Option<Proof> {
    resident
        .workspace_readiness
        .try_lock()
        .ok()?
        .get(workspace)
        .cloned()
}

fn live_child(resident: &Resident) -> bool {
    if !resident
        .pending
        .try_lock()
        .is_ok_and(|pending| pending.is_some())
    {
        return false;
    }
    let Ok(mut child) = resident.child.try_lock() else {
        return false;
    };
    child
        .as_mut()
        .is_some_and(|child| matches!(child.try_wait(), Ok(None)))
}

#[cfg(test)]
#[path = "daemon_edge_library_readiness_tests.rs"]
mod tests;
