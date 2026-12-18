//! Prove a healthy store before acknowledging an observed drain failure.

use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::super::FatalAcknowledgement;
use crate::hook_evidence_store_gate::{try_exclusive_storage_gate, QUARANTINE_PENDING_FILE};
use crate::hook_evidence_writer_op::{acknowledge_current_drained_fatal, drained_fatal};
use crate::local_store_read::STORE_FILE_NAME;
use crate::policy_store::PolicySnapshotStore;
use crate::sqlite_store_probe::{
    observe_store_health, recover_evidence_store, ObservedStoreHealth,
};

const CHECK_LIMIT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
pub(super) enum Outcome<'a> {
    Acknowledged(&'a str),
    Corrupt(&'a str),
    Pending,
}

#[cfg(all(test, unix))]
#[path = "hook_direct_evidence_consumer_health_tests.rs"]
mod tests;

pub(super) fn check_and_recover<'a>(
    store: &PolicySnapshotStore,
    publication: &str,
    expected: &'a FatalAcknowledgement,
    cached_ack: &Mutex<Option<String>>,
    deadline: Instant,
) -> Outcome<'a> {
    let probe = || check(store, publication, expected, cached_ack, deadline);
    let first = probe();
    if matches!(first, Outcome::Acknowledged(_)) {
        return first;
    }
    let home = store.guard_home();
    if expected.epoch != store.direct_evidence().epoch
        || (!matches!(first, Outcome::Corrupt(_)) && !home.join(QUARANTINE_PENDING_FILE).is_file())
    {
        return Outcome::Pending;
    }
    let Some(binding) = store.evidence_consumer_binding(publication, false) else {
        return Outcome::Pending;
    };
    let Some(code) = store
        .with_current_evidence_consumer(&binding, || current_failure_code(home, &expected.id))
        .flatten()
    else {
        return Outcome::Pending;
    };
    let Ok(home) = home.canonicalize() else {
        return Outcome::Pending;
    };
    if recover_evidence_store(
        &home,
        &code,
        deadline.saturating_duration_since(Instant::now()),
    ) {
        return probe();
    }
    Outcome::Pending
}

fn current_failure_code(home: &Path, id: &str) -> Option<String> {
    let fatal = drained_fatal(home)?;
    let code = fatal["code"].as_str()?;
    (fatal["id"].as_str() == Some(id)
        && matches!(
            code,
            "native_guard_store_sqlite_corrupt" | "native_guard_store_sqlite_io"
        ))
    .then(|| code.to_owned())
}

pub(super) fn check<'a>(
    store: &PolicySnapshotStore,
    publication: &str,
    expected: &'a FatalAcknowledgement,
    cached_ack: &Mutex<Option<String>>,
    deadline: Instant,
) -> Outcome<'a> {
    if expected.epoch != store.direct_evidence().epoch || Instant::now() >= deadline {
        return Outcome::Pending;
    }
    let Ok(mut acknowledged) = cached_ack.try_lock() else {
        return Outcome::Pending;
    };
    let Some(binding) = store.evidence_consumer_binding(publication, false) else {
        return Outcome::Pending;
    };
    let id = expected.id.as_str();
    // The previous reply can be lost after the writer's exact failure clears.
    if acknowledged.as_deref() == Some(id) {
        return Outcome::Acknowledged(id);
    }
    let home = store.guard_home();
    let matches_current = || current_failure_code(home, id).is_some();
    if !matches_current() {
        return Outcome::Pending;
    }
    // Resolve the already bound home, including system aliases such as
    // /var on macOS. SQLite must still refuse a linked database leaf.
    let Ok(storage_home) = home.canonicalize() else {
        return Outcome::Pending;
    };
    let Ok(_gate) = try_exclusive_storage_gate(&storage_home) else {
        return Outcome::Pending;
    };
    let health = observe_store_health(
        &storage_home.join(STORE_FILE_NAME),
        deadline.min(Instant::now() + CHECK_LIMIT),
    );
    store
        .with_current_evidence_consumer(&binding, || {
            if Instant::now() >= deadline {
                return Outcome::Pending;
            }
            match health {
                ObservedStoreHealth::Healthy if acknowledge_current_drained_fatal(home, id) => {
                    *acknowledged = Some(id.to_owned());
                    Outcome::Acknowledged(id)
                }
                ObservedStoreHealth::Corrupt if matches_current() => Outcome::Corrupt(id),
                _ => Outcome::Pending,
            }
        })
        .unwrap_or(Outcome::Pending)
}
