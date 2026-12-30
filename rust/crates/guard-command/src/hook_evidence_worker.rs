//! Drain and retire bounded batches on the evidence worker.

use super::*;

/// Reports the worker's exit to a stop waiting on it, however the loop ends.
struct WorkerExit {
    condition: Arc<(Mutex<EvidenceState>, Condvar)>,
}

impl Drop for WorkerExit {
    fn drop(&mut self) {
        let mut state = self.condition.0.lock().unwrap_or_else(|e| e.into_inner());
        state.exited = true;
        self.condition.1.notify_all();
    }
}

impl EvidenceWorker {
    /// `_run` (:324-453).
    pub(super) fn run(&self) {
        let _exit = WorkerExit {
            condition: Arc::clone(&self.condition),
        };
        loop {
            let batch = self.next_batch();
            if batch.is_empty() {
                return;
            }
            let ready = self.journal_batch(&batch);
            let mut settled = Vec::new();
            for (record, ready) in batch.into_iter().zip(ready) {
                if !ready {
                    continue;
                }
                // `next_batch` marked the whole batch in flight; it stays so
                // until every record in it is settled below.
                {
                    let mut state = self.lock_state();
                    if state.stopping
                        && state
                            .drain_deadline
                            .is_some_and(|deadline| Instant::now() >= deadline)
                    {
                        state.degraded = true;
                        state.skipped = true;
                        continue;
                    }
                }
                let outcome = match &record {
                    EvidenceRecord::CommandActivity(command_record) => {
                        self.persist_command_activity(command_record, self.may_wait(&record))
                    }
                    EvidenceRecord::McpDiscovery(discovery_record) => {
                        self.persist_mcp_discovery(discovery_record)
                    }
                    EvidenceRecord::NativeDecisionReceipt(receipt_record) => {
                        self.persist_native_decision_receipt(receipt_record)
                    }
                    EvidenceRecord::GuardEvent(event_record) => {
                        self.persist_guard_event(event_record)
                    }
                };
                let mut state = self.lock_state();
                match outcome {
                    PersistOutcome::Done => {
                        let _ = state.durable.remove(&record.record_id());
                        state.retry_attempts.remove(&record.record_id());
                        state.retry_at.remove(&record.record_id());
                        state.retry_refusals.remove(&record.record_id());
                        state.start_waits.settle(&record.record_id());
                        if record.is_receipt() {
                            state.receipt_processed += 1;
                        }
                        state.processed += 1;
                        settled.push(record.record_id());
                    }
                    PersistOutcome::Deduped => {
                        let _ = state.durable.remove(&record.record_id());
                        state.retry_attempts.remove(&record.record_id());
                        state.retry_at.remove(&record.record_id());
                        state.retry_refusals.remove(&record.record_id());
                        state.start_waits.settle(&record.record_id());
                        if record.is_receipt() {
                            state.receipt_deduped += 1;
                        }
                        settled.push(record.record_id());
                    }
                    PersistOutcome::AwaitStart => {
                        let stopping = state.stopping;
                        state.start_waits.defer(
                            record.record_id(),
                            Instant::now(),
                            stopping,
                            retry_backoff,
                        );
                        state.queued_bytes += record.payload_bytes();
                        state.records.push_back(record.clone());
                    }
                    outcome @ (PersistOutcome::Retry | PersistOutcome::Busy) => {
                        // A failed write is most often another writer holding
                        // the store for longer than this one's short lock
                        // budget. The record is already in the journal, so it
                        // goes to the back of the queue and waits out a
                        // backoff while the records behind it keep moving. A
                        // stop that runs out of drain time leaves it for the
                        // next writer to replay. Only a record the store
                        // refused for another reason on every attempt is
                        // dropped and cleared from the journal.
                        let record_id = record.record_id();
                        let attempt = state
                            .retry_attempts
                            .get(&record_id)
                            .copied()
                            .unwrap_or(0)
                            .saturating_add(1);
                        state.failures += 1;
                        if record.is_receipt() {
                            state.receipt_failures += 1;
                        }
                        state.degraded = true;
                        // Every failure lengthens the backoff, but only a
                        // refusal other than a busy store spends an attempt.
                        let refusals = state.retry_refusals.get(&record_id).copied().unwrap_or(0)
                            + u32::from(matches!(outcome, PersistOutcome::Retry));
                        if refusals >= MAX_STORE_ATTEMPTS {
                            let _ = state.durable.remove(&record_id);
                            state.retry_attempts.remove(&record_id);
                            state.retry_at.remove(&record_id);
                            state.retry_refusals.remove(&record_id);
                            state.start_waits.settle(&record_id);
                            state.dropped += 1;
                            if record.is_receipt() {
                                state.receipt_dropped += 1;
                            }
                            settled.push(record_id);
                        } else {
                            if refusals > 0 {
                                state.retry_refusals.insert(record_id.clone(), refusals);
                            }
                            state.retry_attempts.insert(record_id.clone(), attempt);
                            state
                                .retry_at
                                .insert(record_id, Instant::now() + retry_backoff(attempt));
                            state.queued_bytes += record.payload_bytes();
                            state.records.push_back(record.clone());
                        }
                    }
                }
            }
            self.settle_journal_batch(&settled);
            self.lock_state().in_flight = false;
        }
    }

    /// `_next_batch` (:454-463).
    ///
    /// Only records that are due go into a batch: one waiting out a retry
    /// backoff keeps its place in the queue. With nothing due the worker
    /// sleeps until the first retry is due, a submission arrives or a stop
    /// asks it to drain, and never past the stop's drain deadline.
    fn next_batch(&self) -> Vec<EvidenceRecord> {
        let mut state = self.lock_state();
        loop {
            if state.stopping && state.records.is_empty() && state.admitting != 0 {
                state = self
                    .condition
                    .1
                    .wait(state)
                    .unwrap_or_else(|e| e.into_inner());
                continue;
            }
            let now = Instant::now();
            if state
                .retirement_retry
                .as_ref()
                .is_some_and(|(due, _)| *due <= now || state.stopping)
            {
                let (_, ids) = state.retirement_retry.take().unwrap();
                let stopping = state.stopping;
                state.in_flight = true;
                drop(state);
                self.settle_journal_batch(&ids);
                state = self.lock_state();
                state.in_flight = false;
                if stopping {
                    // Leave a failed final cleanup durable for the next resident.
                    state.retirement_retry = None;
                }
                continue;
            }
            let drain_over =
                state.stopping && state.drain_deadline.is_none_or(|deadline| now >= deadline);
            if drain_over
                || state
                    .records
                    .iter()
                    .any(|record| is_due(&state, record, now))
            {
                break;
            }
            if state.records.is_empty() && state.retirement_retry.is_none() {
                if state.stopping {
                    break;
                }
                state = self
                    .condition
                    .1
                    .wait(state)
                    .unwrap_or_else(|e| e.into_inner());
                continue;
            }
            let mut wake = state
                .records
                .iter()
                .filter_map(|record| due_at(&state, record))
                .chain(state.retirement_retry.as_ref().map(|(due, _)| *due))
                .min()
                .unwrap_or(now);
            if let Some(deadline) = state.drain_deadline.filter(|_| state.stopping) {
                wake = wake.min(deadline);
            }
            let (guard, _) = self
                .condition
                .1
                .wait_timeout(state, wake.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
        }
        if state.records.is_empty() {
            return Vec::new();
        }
        if !state.stopping && self.batch_wait_seconds > 0.0 {
            let (guard, _) = self
                .condition
                .1
                .wait_timeout(state, Duration::from_secs_f64(self.batch_wait_seconds))
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
        }
        // Once a stop's drain time is over, every record is handed back so
        // the worker can leave each one in the journal and exit.
        let now = Instant::now();
        let take_all =
            state.stopping && state.drain_deadline.is_none_or(|deadline| now >= deadline);
        let mut batch = Vec::new();
        let mut waiting = VecDeque::new();
        while let Some(record) = state.records.pop_front() {
            if batch.len() >= self.max_batch {
                state.records.push_front(record);
                break;
            }
            if !take_all && !is_due(&state, &record, now) {
                waiting.push_back(record);
                continue;
            }
            state.queued_bytes = state.queued_bytes.saturating_sub(record.payload_bytes());
            if record.retry_append() && !state.durable.contains_key(&record.record_id()) {
                state.appending += 1;
                state.appending_bytes += record.payload_bytes();
            }
            batch.push(record);
        }
        while let Some(record) = waiting.pop_back() {
            state.records.push_front(record);
        }
        // A popped batch is in no queue and not yet journaled; mark it in
        // flight under the same lock, so `settlement` never misses it.
        state.in_flight |= !batch.is_empty();
        batch
    }
}
