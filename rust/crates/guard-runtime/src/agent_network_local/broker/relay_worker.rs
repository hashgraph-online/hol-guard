use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::membership::{poll, InboxLane};
use super::*;
use crate::agent_network_local::core::{load, save};

pub(super) const ACTIVE_RUNTIME_LIMIT: usize = 64;
static IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static NEXT_RUNTIME: AtomicUsize = AtomicUsize::new(0);

pub(super) fn check_membership_capacity(home: &Path) -> Result<(), (u16, Value)> {
    let state = load(home);
    if state.recovery.required {
        return Err((409, json!({"error":"network_recovery_required"})));
    }
    if state.membership_runtimes.len() >= ACTIVE_RUNTIME_LIMIT
        && state
            .membership_runtimes
            .iter()
            .all(|id| load_grant(home, &json!({"runtime_id":id})).is_ok())
    {
        return Err((429, json!({"error":"broker_membership_runtime_limit"})));
    }
    Ok(())
}

/// Called under NETWORK_STATE_LOCK before publishing the encrypted grant.
pub(super) fn record_membership_runtime(home: &Path, runtime_id: &str) -> Result<(), (u16, Value)> {
    let mut state = load(home);
    if state.recovery.required {
        return Err((409, json!({"error":"network_recovery_required"})));
    }
    state
        .membership_runtimes
        .retain(|id| id != runtime_id && load_grant(home, &json!({"runtime_id":id})).is_ok());
    if state.membership_runtimes.len() >= ACTIVE_RUNTIME_LIMIT {
        return Err((429, json!({"error":"broker_membership_runtime_limit"})));
    }
    state.membership_runtimes.push(runtime_id.to_owned());
    save(home, &state).map_err(|code| (500, json!({"error":code})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_runtime_binding_is_durable_and_idempotent() {
        let home = tempfile::tempdir().unwrap();
        let runtime_id = "368d96d2-ae26-44f9-a97d-18948313609d";
        record_membership_runtime(home.path(), runtime_id).unwrap();
        record_membership_runtime(home.path(), runtime_id).unwrap();
        assert_eq!(load(home.path()).membership_runtimes, [runtime_id]);
    }
}

struct Busy;

impl Drop for Busy {
    fn drop(&mut self) {
        IN_FLIGHT.store(false, Ordering::Release);
    }
}

/// Reuse the daemon's heartbeat. A separate relay thread exists only during
/// a bounded pass for an opted-in Cluster with a usable local pairing.
pub(crate) fn kick_membership_relay(home: &Path) {
    if gate(home).is_err() || IN_FLIGHT.load(Ordering::Acquire) {
        return;
    }
    let Ok(_state_lock) = NETWORK_STATE_LOCK.try_lock() else {
        return;
    };
    let state = load(home);
    if state.recovery.required {
        return;
    }
    let sync = crate::agent_network_local::work::needs_sync(&state);
    let start =
        NEXT_RUNTIME.fetch_add(1, Ordering::Relaxed) % state.membership_runtimes.len().max(1);
    let body = (0..state.membership_runtimes.len())
        .filter(|_| !state.networks.is_empty())
        .map(|offset| {
            &state.membership_runtimes[(start + offset) % state.membership_runtimes.len()]
        })
        .map(|id| json!({"runtime_id":id}))
        .find(|body| load_grant(home, body).is_ok());
    if !sync && body.is_none() {
        return;
    }
    if IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let home = home.to_path_buf();
    let busy = Busy;
    // If spawn fails, dropping the closure also drops the busy guard.
    let _ = std::thread::Builder::new()
        .name("agent-network-relay".to_owned())
        .spawn(move || {
            let _busy = busy;
            if sync {
                use crate::agent_network_local::resident_read::{lookup, Lookup};
                let _ = lookup(&home, Lookup::SyncNetworkWork {});
            }
            let Some(body) = body else { return };
            let _ = broker_membership_poll(&home, &body);
            let _ = broker_membership_flush(&home, &body);
            let _ = poll(&home, &body, InboxLane::Context);
        });
}
