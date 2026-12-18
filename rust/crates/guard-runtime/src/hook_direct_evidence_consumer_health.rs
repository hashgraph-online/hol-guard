//! Prove a healthy store before acknowledging an observed drain failure.

use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use super::super::FatalAcknowledgement;
use crate::hook_evidence_store_gate::{try_exclusive_storage_gate, QUARANTINE_PENDING_FILE};
use crate::hook_evidence_writer_op::{
    acknowledge_current_drained_fatal, drained_fatal, recovered_drained_fatal_matches,
    refresh_corrupt_store_key,
};
use crate::local_store_read::STORE_FILE_NAME;
use crate::policy_store::{policy_store_direct_lane::DirectLaneBinding, PolicySnapshotStore};
use crate::sqlite_store_probe::{
    observe_store_health, proves_store_health, recover_evidence_store_identity,
    refreshed_corrupt_store_key, start_evidence_store_recovery, ObservedStoreHealth,
    RecoveredStore,
};

const CHECK_LIMIT: Duration = Duration::from_secs(1);
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
pub(super) enum Outcome<'a> {
    Acknowledged(&'a str),
    Corrupt(&'a str),
    Pending,
}

#[cfg(all(test, unix))]
#[path = "hook_direct_evidence_consumer_health_tests.rs"]
mod tests;

pub(super) struct Recovery {
    id: String,
    completion: mpsc::Receiver<Option<RecoveredStore>>,
    repaired: Option<RecoveredStore>,
}

pub(super) enum Authority<'a> {
    Consumer(&'a Arc<DirectLaneBinding>, bool),
    SealedLegacy(Option<&'a Arc<DirectLaneBinding>>),
}

impl Authority<'_> {
    fn with_current<T>(
        &self,
        store: &PolicySnapshotStore,
        effect: impl FnOnce() -> T,
    ) -> Option<T> {
        match self {
            Self::Consumer(binding, withdrawn) => {
                store.with_current_evidence_consumer(binding, *withdrawn, effect)
            }
            Self::SealedLegacy(seal) => store.with_legacy_evidence_seal(*seal, effect),
        }
    }
}

pub(super) fn check_and_recover<'a>(
    store: &PolicySnapshotStore,
    publication: &str,
    expected: &'a FatalAcknowledgement,
    cached_ack: &Mutex<Option<String>>,
    recovery: &mut Option<Recovery>,
    after_withdrawal: bool,
    deadline: Instant,
) -> Outcome<'a> {
    let Some(binding) = store.evidence_consumer_binding(publication, after_withdrawal) else {
        return Outcome::Pending;
    };
    recover_authorized(
        store,
        Authority::Consumer(&binding, after_withdrawal),
        expected,
        cached_ack,
        recovery,
        deadline,
    )
}

pub(super) fn recover_authorized<'a>(
    store: &PolicySnapshotStore,
    authority: Authority<'_>,
    expected: &'a FatalAcknowledgement,
    cached_ack: &Mutex<Option<String>>,
    recovery: &mut Option<Recovery>,
    deadline: Instant,
) -> Outcome<'a> {
    if expected.epoch != store.direct_evidence().epoch {
        return Outcome::Pending;
    }
    let home = store.guard_home();
    let fatal = current_failure(home, &expected.id);
    if let Some(worker) = recovery.as_mut() {
        if worker.id != expected.id {
            if fatal.is_some() {
                *recovery = None;
            }
        } else if worker.repaired.is_none() {
            match worker.completion.try_recv() {
                Ok(Some(proof)) => worker.repaired = Some(proof),
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => *recovery = None,
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
    }
    let key = fatal.as_ref().and_then(|fatal| fatal["store_key"].as_str());
    let repaired = recovery
        .as_ref()
        .filter(|worker| worker.id == expected.id)
        .and_then(|worker| worker.repaired.as_ref());
    let first = check_authorized(
        store,
        &authority,
        expected,
        cached_ack,
        deadline,
        |database, health| {
            let repaired_here = || repaired.is_some_and(|proof| proof.matches(database));
            if health == ObservedStoreHealth::Healthy {
                return repaired_here()
                    || key.is_some_and(|key| proves_store_health(database, key));
            }
            if let Some(current) =
                key.and_then(|previous| refreshed_corrupt_store_key(database, previous, repaired))
            {
                // Give the newly observed failure its own ID so an old
                // acknowledgement cannot clear it.
                refresh_corrupt_store_key(home, &expected.id, current);
            }
            false
        },
    );
    if matches!(first, Outcome::Acknowledged(_)) {
        if recovery
            .as_ref()
            .is_some_and(|worker| worker.id == expected.id)
        {
            *recovery = None;
        }
        return first;
    }
    if matches!(first, Outcome::Corrupt(_)) && repaired.is_some() {
        *recovery = None;
    }
    if recovery.is_some()
        || Instant::now() >= deadline
        || (!matches!(first, Outcome::Corrupt(_)) && !home.join(QUARANTINE_PENDING_FILE).is_file())
    {
        return Outcome::Pending;
    }
    let Some((code, key)) = authority
        .with_current(store, || {
            let fatal = current_failure(home, &expected.id)?;
            Some((
                fatal["code"].as_str()?.to_owned(),
                fatal["store_key"].as_str()?.to_owned(),
            ))
        })
        .flatten()
    else {
        return Outcome::Pending;
    };
    let Ok(home) = home.canonicalize() else {
        return Outcome::Pending;
    };
    // The detached worker gets its own storage deadline. The poll checks
    // the result and acknowledges it only while the consumer still owns it.
    *recovery = start_evidence_store_recovery(&home, move |home| {
        recover_evidence_store_identity(home, &code, &key, RECOVERY_TIMEOUT)
    })
    .map(|completion| Recovery {
        id: expected.id.clone(),
        completion,
        repaired: None,
    });
    Outcome::Pending
}

fn current_failure(home: &Path, id: &str) -> Option<serde_json::Value> {
    let fatal = drained_fatal(home)?;
    let code = fatal["code"].as_str()?;
    (fatal["id"].as_str() == Some(id)
        && matches!(
            code,
            "native_guard_store_sqlite_corrupt" | "native_guard_store_sqlite_io"
        ))
    .then_some(fatal)
}

pub(super) fn check<'a>(
    store: &PolicySnapshotStore,
    publication: &str,
    expected: &'a FatalAcknowledgement,
    cached_ack: &Mutex<Option<String>>,
    after_withdrawal: bool,
    deadline: Instant,
    prove_store: impl FnOnce(&Path) -> bool,
) -> Outcome<'a> {
    let Some(binding) = store.evidence_consumer_binding(publication, after_withdrawal) else {
        return Outcome::Pending;
    };
    check_authorized(
        store,
        &Authority::Consumer(&binding, after_withdrawal),
        expected,
        cached_ack,
        deadline,
        |database, health| health == ObservedStoreHealth::Healthy && prove_store(database),
    )
}

fn check_authorized<'a>(
    store: &PolicySnapshotStore,
    authority: &Authority<'_>,
    expected: &'a FatalAcknowledgement,
    cached_ack: &Mutex<Option<String>>,
    deadline: Instant,
    prove_store: impl FnOnce(&Path, ObservedStoreHealth) -> bool,
) -> Outcome<'a> {
    if expected.epoch != store.direct_evidence().epoch || Instant::now() >= deadline {
        return Outcome::Pending;
    }
    let Ok(mut acknowledged) = cached_ack.try_lock() else {
        return Outcome::Pending;
    };
    let id = expected.id.as_str();
    // The previous reply can be lost after the writer's exact failure clears.
    if acknowledged.as_deref() == Some(id) {
        return authority
            .with_current(store, || Outcome::Acknowledged(id))
            .unwrap_or(Outcome::Pending);
    }
    let home = store.guard_home();
    // Resolve the already bound home, including system aliases such as
    // /var on macOS. SQLite must still refuse a linked database leaf.
    let Ok(storage_home) = home.canonicalize() else {
        return Outcome::Pending;
    };
    let Ok(_gate) = try_exclusive_storage_gate(&storage_home) else {
        return Outcome::Pending;
    };
    let database = storage_home.join(STORE_FILE_NAME);
    let matches_current = || current_failure(home, id).is_some();
    // A writer may finish recovery before the drain processes its notice.
    // Confirm its proof against the current store under the same gate.
    let recovered_here = || recovered_drained_fatal_matches(home, id, &database);
    if !matches_current() && !recovered_here() {
        return Outcome::Pending;
    }
    let health = observe_store_health(&database, deadline.min(Instant::now() + CHECK_LIMIT));
    authority
        .with_current(store, || {
            if Instant::now() >= deadline {
                return Outcome::Pending;
            }
            match health {
                ObservedStoreHealth::Healthy => {
                    if recovered_here()
                        || (prove_store(&database, health)
                            && acknowledge_current_drained_fatal(home, id))
                    {
                        *acknowledged = Some(id.to_owned());
                        Outcome::Acknowledged(id)
                    } else {
                        Outcome::Pending
                    }
                }
                ObservedStoreHealth::Corrupt if matches_current() => {
                    prove_store(&database, health);
                    Outcome::Corrupt(id)
                }
                _ => Outcome::Pending,
            }
        })
        .unwrap_or(Outcome::Pending)
}
