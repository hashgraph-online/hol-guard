//! Keep journal I/O outside the queue mutex and amortize it over bounded batches.

use super::*;

impl EvidenceRecord {
    pub(super) fn retry_append(&self) -> bool {
        // Discovery append retry requires durable catalog ordering. Until
        // then, preserve its existing counted pre-durable refusal path.
        matches!(self, Self::CommandActivity(_))
    }
}

impl EvidenceState {
    // The writer releases the queue lock for disk I/O. Reserve room for
    // unjournaled activities until we know which ones must return to it.
    pub(super) fn has_room(
        &self,
        record: &EvidenceRecord,
        max_records: usize,
        max_bytes: usize,
    ) -> bool {
        self.records.len() + self.appending + self.admitting < max_records
            && self.queued_bytes
                + self.appending_bytes
                + self.admitting_bytes
                + record.payload_bytes()
                <= max_bytes
    }

    fn retry_append_later(&mut self, record: &EvidenceRecord) -> bool {
        let now = Instant::now();
        if self.stopping && self.drain_deadline.is_none_or(|deadline| now >= deadline) {
            self.skipped = true;
            self.append_lost = true;
            return false;
        }
        let id = record.record_id();
        let attempts = self.retry_attempts.entry(id.clone()).or_default();
        *attempts = attempts.saturating_add(1);
        self.retry_at.insert(id, now + retry_backoff(*attempts));
        self.queued_bytes += record.payload_bytes();
        self.records.push_back(record.clone());
        true
    }
}

impl EvidenceWorker {
    pub(super) fn journal_batch(&self, batch: &[EvidenceRecord]) -> Vec<bool> {
        let pending = {
            let mut state = self.lock_state();
            state.in_flight = true;
            batch
                .iter()
                .enumerate()
                .filter(|(_, record)| !state.durable.contains_key(&record.record_id()))
                .collect::<Vec<_>>()
        };
        let records = pending
            .iter()
            .map(|(_, record)| *record)
            .collect::<Vec<_>>();
        let mut outcomes = self
            .deps
            .journal
            .append_journal_batch(&self.journal_path, &records)
            .into_iter();
        let mut ready = vec![true; batch.len()];
        let mut state = self.lock_state();
        state.appending = 0;
        state.appending_bytes = 0;
        let mut lost_receipts = false;
        for (index, record) in pending {
            // A seam contract violation cannot let an unjournaled record
            // reach the store. Every pending record needs its own result.
            if outcomes.next().is_some_and(|result| result.is_ok()) {
                state.retry_attempts.remove(&record.record_id());
                state.retry_at.remove(&record.record_id());
                state.durable.insert(record.record_id(), record.clone());
            } else {
                ready[index] = false;
                state.failures += 1;
                state.degraded = true;
                if record.retry_append() && state.retry_append_later(record) {
                    continue;
                }
                state.dropped += 1;
                if record.is_receipt() {
                    state.receipt_dropped += 1;
                    state.receipt_failures += 1;
                    // The store never saw this receipt. A later submission
                    // must be able to journal it under the same decision ID.
                    lost_receipts |= state.receipt_seen.remove(&record.record_id());
                }
            }
        }
        if lost_receipts {
            // Remove stale eviction entries before another sender can reuse
            // an ID. Scan the bounded cache once even for a failed batch.
            let EvidenceState {
                receipt_seen,
                receipt_seen_order,
                ..
            } = &mut *state;
            receipt_seen_order.retain(|id| receipt_seen.contains(id));
        }
        ready
    }

    pub(super) fn settle_journal_batch(&self, settled: &[String]) {
        if settled.is_empty() {
            return;
        }
        // Remove the pending copy first. On interruption the primary still
        // provides the durable replay identity for every settled record.
        let pending: Vec<_> = {
            let state = self.lock_state();
            settled
                .iter()
                .filter(|id| state.pending_activities.contains(*id))
                .cloned()
                .collect()
        };
        let mut primary = settled.to_vec();
        if !pending.is_empty() {
            let result = self.deps.journal.retire_pending_activities(
                &self.journal_path,
                &pending,
                self.max_bytes,
            );
            let mut state = self.lock_state();
            match result {
                Ok(invalid) => {
                    state.failures += invalid;
                    state.degraded |= invalid != 0;
                    for id in &pending {
                        state.pending_activities.remove(id);
                    }
                }
                Err(_) => {
                    state.degraded = true;
                    state.failures += 1;
                    primary.retain(|id| !state.pending_activities.contains(id));
                    let (_, retry) = state.retirement_retry.get_or_insert_with(|| {
                        (Instant::now() + Duration::from_millis(250), Vec::new())
                    });
                    retry.extend(pending);
                }
            }
        }
        if primary.is_empty() {
            return;
        }
        // Completed store writes remain replayable until this single atomic
        // rewrite succeeds. Existing store identities dedupe any replay.
        let failures = self
            .deps
            .journal
            .rewrite_journal_batch(&self.journal_path, &primary, self.max_bytes)
            .unwrap_or(1);
        if failures > 0 {
            let mut state = self.lock_state();
            state.failures += failures;
            state.degraded = true;
        }
    }
}
