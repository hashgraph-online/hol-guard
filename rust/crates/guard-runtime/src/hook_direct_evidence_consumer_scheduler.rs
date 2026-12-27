//! Drives the native evidence consumer independently of library polling.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crate::policy_store::PolicySnapshotStore;

use super::super::{IDLE_MULTIPLIER, MAX_IDLE_POLL};
use super::POLL;

pub(crate) struct EvidenceWorker {
    store: Arc<PolicySnapshotStore>,
    thread: Option<JoinHandle<()>>,
}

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
                    (wait * IDLE_MULTIPLIER).min(MAX_IDLE_POLL)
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
