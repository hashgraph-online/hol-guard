//! Exclusive managed-resident ownership of queued direct evidence.

use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(unix, windows))]
use std::sync::Arc;
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::thread;
#[cfg(any(unix, windows))]
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Value};

use super::batch_outcome::{commit_while, CommittedBatch};
use super::{acknowledge, commit_queued, note_counters, Batch, ConsumerPublication};
use crate::hook_evidence_writer_op::{drained_fatal, drained_writer_health, DrainedWriterHealth};
use crate::policy_store::{policy_store_direct_lane::DirectLaneBinding, PolicySnapshotStore};

#[path = "hook_direct_evidence_consumer_health.rs"]
mod health;

#[cfg(any(unix, windows))]
const POLL: Duration = Duration::from_millis(250);
const RETRY: Duration = Duration::from_millis(5);
const BUSY: &str = "direct_hook_evidence_consumer_busy";
const STALE: &str = "direct_hook_evidence_consumer_stale";

#[derive(Default)]
pub(crate) struct NativeEvidenceConsumer {
    gate: Mutex<ConsumerState>,
    totals: Mutex<Totals>,
    running: AtomicBool,
    healthy_ack: Mutex<Option<String>>,
}

#[derive(Default)]
pub(super) struct ConsumerState {
    retired: Option<String>,
    recovery: Option<health::Recovery>,
}

#[derive(Clone, Copy, Default, Serialize)]
struct Totals {
    pages: usize,
    records: usize,
    failures: usize,
}

impl NativeEvidenceConsumer {
    pub(super) fn healthy_acknowledgement<'a>(
        &self,
        store: &PolicySnapshotStore,
        batch: &'a Batch,
    ) -> Option<&'a str> {
        let expected = batch.store_fatal_check.as_ref()?;
        let cached = self.healthy_ack.try_lock().ok()?;
        (expected.epoch == store.direct_evidence().epoch
            && cached.as_deref() == Some(expected.id.as_str()))
        .then_some(expected.id.as_str())
    }

    pub(super) fn legacy_exclusive(&self) -> Result<MutexGuard<'_, ConsumerState>, String> {
        self.gate.lock().map_err(|_| BUSY.to_owned())
    }

    #[cfg(any(unix, windows))]
    fn try_exclusive(&self) -> Result<MutexGuard<'_, ConsumerState>, String> {
        self.gate.try_lock().map_err(|_| BUSY.to_owned())
    }

    pub(super) fn exclusive_until(
        &self,
        deadline: Instant,
    ) -> Result<MutexGuard<'_, ConsumerState>, String> {
        loop {
            if Instant::now() >= deadline {
                return Err(BUSY.to_owned());
            }
            match self.gate.try_lock() {
                Ok(guard) if Instant::now() < deadline => return Ok(guard),
                Ok(_) => return Err(BUSY.to_owned()),
                Err(TryLockError::Poisoned(_)) => return Err(BUSY.to_owned()),
                Err(TryLockError::WouldBlock) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(BUSY.to_owned());
                    }
                    thread::sleep(RETRY.min(remaining));
                }
            }
        }
    }

    pub(super) fn request(
        &self,
        store: &PolicySnapshotStore,
        requested: &ConsumerPublication,
        batch: &Batch,
        deadline: Instant,
    ) -> Result<Vec<u8>, String> {
        let publication = requested.publication.as_str();
        if requested.resident_generation != store.evidence_consumer_generation() {
            return Err(STALE.to_owned());
        }
        let queue = store.direct_evidence();
        if store.evidence_consumer_publication().as_deref() != Some(publication) {
            if !batch.shutdown {
                return Err(STALE.to_owned());
            }
            // The attested peer owns the queue, or withdrew with it settled.
            // Wait out any page this publication committed before it lost the
            // ACK, then hand off. Otherwise a publisher another publisher
            // displaced still drains its own queue below, from the binding
            // withdrawn with its lease.
            if handed_off(store, queue, publication).is_some() {
                let mut state = self.exclusive_until(deadline)?;
                let Some(handoff) = handed_off(store, queue, publication) else {
                    return Err(STALE.to_owned());
                };
                let recovered = if matches!(handoff, Handoff::RetiredPeer) {
                    self.recover_shutdown(store, publication, batch, &mut state, deadline)
                } else {
                    None
                };
                let acknowledged = recovered
                    .or_else(|| acknowledge(store, batch))
                    .or_else(|| self.healthy_acknowledgement(store, batch));
                let mut outcome = CommittedBatch::default();
                let quiesced = match handoff {
                    // The live peer's own drains report its writer's health.
                    Handoff::LivePeer => true,
                    // No publisher is left to report it, so this drain does.
                    Handoff::RetiredPeer => match drained_writer_health(store.guard_home()) {
                        DrainedWriterHealth::Observed(fatal) => {
                            outcome.store_fatal = fatal.filter(|fatal| !fatal.is_null());
                            outcome.store_fatal.is_none() && settled(store, queue)
                        }
                        DrainedWriterHealth::Busy => false,
                    },
                };
                return outcome.into_wire_with_consumer(
                    queue,
                    acknowledged,
                    Some(self.status(quiesced)),
                    Some(batch),
                );
            }
        }
        // Routine observations neither acquire the consumer gate nor start a writer.
        if !batch.shutdown {
            let check = batch.store_fatal_check.as_ref().map(|expected| {
                if batch.recover_store {
                    let Ok(mut state) = self.exclusive_until(deadline) else {
                        return health::Outcome::Pending;
                    };
                    if state.retired.as_deref() == Some(publication) {
                        return health::Outcome::Pending;
                    }
                    return health::check_and_recover(
                        store,
                        publication,
                        expected,
                        &self.healthy_ack,
                        &mut state.recovery,
                        false,
                        deadline,
                    );
                }
                health::check(
                    store,
                    publication,
                    expected,
                    &self.healthy_ack,
                    false,
                    deadline,
                    |_| true,
                )
            });
            let acknowledged = match check {
                Some(health::Outcome::Acknowledged(id)) => Some(id),
                _ => acknowledge(store, batch),
            };
            let observed = CommittedBatch {
                store_fatal: pending_fatal(store),
                store_fatal_repair: match check {
                    Some(health::Outcome::Corrupt(id)) if !batch.recover_store => {
                        Some(id.to_owned())
                    }
                    _ => None,
                },
                ..CommittedBatch::default()
            };
            note_counters(store.guard_home(), queue);
            return observed.into_wire_with_consumer(
                queue,
                acknowledged,
                Some(self.status(false)),
                Some(batch),
            );
        }

        let mut state = self.exclusive_until(deadline)?;
        if store.evidence_consumer_binding(publication, true).is_none() {
            return Err(STALE.to_owned());
        }
        state.retired = Some(publication.to_owned());
        let recovered = self.recover_shutdown(store, publication, batch, &mut state, deadline);
        let acknowledged = recovered
            .or_else(|| acknowledge(store, batch))
            .or_else(|| self.healthy_acknowledgement(store, batch));
        let mut outcome = self.commit(store, publication, true, deadline)?;
        let observed = match drained_writer_health(store.guard_home()) {
            DrainedWriterHealth::Observed(fatal) => {
                if outcome.store_fatal.is_none() {
                    outcome.store_fatal = fatal.filter(|fatal| !fatal.is_null());
                }
                true
            }
            DrainedWriterHealth::Busy => false,
        };
        let quiesced = observed
            && outcome.failure.is_none()
            && outcome.store_fatal.is_none()
            && settled(store, queue)
            && store.evidence_consumer_binding(publication, true).is_some();
        note_counters(store.guard_home(), queue);
        outcome.into_wire_with_consumer(
            queue,
            acknowledged,
            Some(self.status(quiesced)),
            Some(batch),
        )
    }

    fn recover_shutdown<'a>(
        &self,
        store: &PolicySnapshotStore,
        publication: &str,
        batch: &'a Batch,
        state: &mut ConsumerState,
        deadline: Instant,
    ) -> Option<&'a str> {
        let expected = batch
            .store_fatal_check
            .as_ref()
            .filter(|_| batch.recover_store)?;
        match health::check_and_recover(
            store,
            publication,
            expected,
            &self.healthy_ack,
            &mut state.recovery,
            true,
            deadline,
        ) {
            health::Outcome::Acknowledged(id) => Some(id),
            _ => None,
        }
    }

    pub(super) fn recover_legacy_shutdown<'a>(
        &self,
        store: &PolicySnapshotStore,
        seal: Option<&std::sync::Arc<DirectLaneBinding>>,
        batch: &'a Batch,
        state: &mut ConsumerState,
        deadline: Instant,
    ) -> Option<&'a str> {
        let expected = batch
            .store_fatal_check
            .as_ref()
            .filter(|_| batch.recover_store)?;
        match health::recover_authorized(
            store,
            health::Authority::SealedLegacy(seal),
            expected,
            &self.healthy_ack,
            &mut state.recovery,
            deadline,
        ) {
            health::Outcome::Acknowledged(id) => Some(id),
            _ => None,
        }
    }

    fn status(&self, quiesced: bool) -> Value {
        let totals = self
            .totals
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        json!({"quiesced": quiesced, "totals": *totals})
    }

    pub(super) fn legacy_totals(&self) -> Option<Value> {
        let totals = self
            .totals
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        (totals.pages != 0 || totals.records != 0 || totals.failures != 0).then(|| json!(*totals))
    }

    fn commit(
        &self,
        store: &PolicySnapshotStore,
        publication: &str,
        shutdown: bool,
        deadline: Instant,
    ) -> Result<CommittedBatch, String> {
        let home = store.guard_home();
        let queue = store.direct_evidence();
        let result = commit_while(shutdown, deadline, || {
            if !shutdown && !self.running.load(Ordering::Acquire) {
                return Ok(None);
            }
            let Some(binding) = store.evidence_consumer_binding(publication, shutdown) else {
                return Ok(None);
            };
            let page = commit_queued(
                home.to_str().ok_or_else(|| STALE.to_owned())?,
                queue,
                binding.review.review_oauth_source.as_deref(),
            )?;
            Ok(Some(page))
        });
        // Keep cumulative diagnostics so a lost observer reply cannot lose
        // counts. The queue epoch scopes them to this resident generation.
        let mut totals = self
            .totals
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match &result {
            Ok(batch) => {
                totals.pages = totals.pages.saturating_add(batch.pages);
                totals.records = totals.records.saturating_add(batch.record_count);
                totals.failures = totals
                    .failures
                    .saturating_add(usize::from(batch.failure.is_some()));
            }
            Err(_) => totals.failures = totals.failures.saturating_add(1),
        }
        result
    }

    #[cfg(any(unix, windows))]
    fn tick(&self, store: &PolicySnapshotStore) -> bool {
        if !self.running.load(Ordering::Acquire) {
            return false;
        }
        let Ok(mut state) = self.try_exclusive() else {
            return false;
        };
        let DrainedWriterHealth::Observed(fatal) = drained_writer_health(store.guard_home()) else {
            return false;
        };
        let fatal = fatal.as_ref().filter(|fatal| !fatal.is_null());
        if fatal.is_none() && store.direct_evidence().pending_len() == 0 {
            return false;
        }
        let Some(publication) = store.evidence_consumer_publication() else {
            return false;
        };
        if state.retired.as_deref() == Some(&publication) {
            return false;
        }
        let deadline = Instant::now() + POLL;
        if let Some(fatal) = fatal {
            let Some(id) = fatal["id"].as_str() else {
                return false;
            };
            let expected = super::FatalAcknowledgement {
                epoch: store.direct_evidence().epoch.clone(),
                id: id.to_owned(),
            };
            return matches!(
                health::check_and_recover(
                    store,
                    &publication,
                    &expected,
                    &self.healthy_ack,
                    &mut state.recovery,
                    false,
                    deadline,
                ),
                health::Outcome::Acknowledged(_)
            );
        }
        let outcome = self.commit(store, &publication, false, deadline);
        note_counters(store.guard_home(), store.direct_evidence());
        outcome.is_ok_and(|batch| {
            batch.record_count > 0 && batch.failure.is_none() && batch.store_fatal.is_none()
        })
    }
}

/// A relay commit queues evidence without the consumer gate, and a ticket it
/// still holds can commit after this drain answered.
fn settled(
    store: &PolicySnapshotStore,
    queue: &crate::hook_direct_evidence::DirectEvidenceQueue,
) -> bool {
    store
        .mcp_relay_pending()
        .settled_with(queue, Instant::now())
}

fn pending_fatal(store: &PolicySnapshotStore) -> Option<Value> {
    drained_fatal(store.guard_home()).filter(|fatal| !fatal.is_null())
}

#[cfg(any(unix, windows))]
pub(crate) struct EvidenceWorker {
    store: Arc<PolicySnapshotStore>,
    thread: Option<JoinHandle<()>>,
}

#[cfg(any(unix, windows))]
pub(crate) fn start_native_consumer(
    store: &Arc<PolicySnapshotStore>,
) -> Result<EvidenceWorker, String> {
    store
        .direct_evidence()
        .consumer
        .running
        .store(true, Ordering::Release);
    let worker_store = Arc::clone(store);
    let thread = thread::Builder::new()
        .name("guard-direct-evidence".to_owned())
        .spawn(move || {
            let consumer = &worker_store.direct_evidence().consumer;
            let mut wait = POLL;
            while consumer.running.load(Ordering::Acquire) {
                wait = if consumer.tick(&worker_store) {
                    POLL
                } else {
                    (wait * 2).min(super::MAX_IDLE_POLL)
                };
                thread::park_timeout(wait);
            }
        })
        .map_err(|_| {
            store
                .direct_evidence()
                .consumer
                .running
                .store(false, Ordering::Release);
            "direct_hook_evidence_consumer_start_failed".to_owned()
        })?;
    Ok(EvidenceWorker {
        store: Arc::clone(store),
        thread: Some(thread),
    })
}

#[cfg(any(unix, windows))]
impl Drop for EvidenceWorker {
    fn drop(&mut self) {
        self.store
            .direct_evidence()
            .consumer
            .running
            .store(false, Ordering::Release);
        if let Some(worker) = self.thread.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

/// How a withdrawn publication's shutdown drain hands off the queue.
#[cfg_attr(not(unix), allow(dead_code))]
enum Handoff {
    /// A peer's live ACK attests the lane; that peer owns the queue.
    LivePeer,
    /// The peer the lane was handed to withdrew cleanly and left the queue
    /// settled.
    RetiredPeer,
}

/// Whether a withdrawn publication may hand off, and to what.
#[cfg(unix)]
fn handed_off(
    store: &PolicySnapshotStore,
    queue: &crate::hook_direct_evidence::DirectEvidenceQueue,
    publication: &str,
) -> Option<Handoff> {
    if store.evidence_consumer_superseded(publication) {
        Some(Handoff::LivePeer)
    } else if !queue.has_unsettled_work() && store.evidence_consumer_peer_retired(publication) {
        Some(Handoff::RetiredPeer)
    } else {
        None
    }
}

/// Windows authorizes shutdown drains through its own ACK records
/// (`policy_store_direct_lane_windows_evidence.rs`).
#[cfg(not(unix))]
fn handed_off(
    _store: &PolicySnapshotStore,
    _queue: &crate::hook_direct_evidence::DirectEvidenceQueue,
    _publication: &str,
) -> Option<Handoff> {
    None
}

#[cfg(all(test, unix))]
#[path = "hook_direct_evidence_consumer_tests.rs"]
mod tests;
