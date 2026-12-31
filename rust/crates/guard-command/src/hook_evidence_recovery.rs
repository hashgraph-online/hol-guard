//! Restore the primary journal and reconcile interrupted promotions.

use super::*;

impl RuntimeHookEvidenceWriter {
    /// `_recover_journal` (:468-490) — replay durable records after restart.
    pub(super) fn _recover_journal(&self) {
        for pending in [false, true] {
            self.recover_records(pending);
        }
    }

    fn recover_records(&self, pending: bool) {
        let journal = &self.deps.journal;
        let result = if pending {
            journal.recover_pending_activities(&self.journal_path, self.max_bytes)
        } else {
            journal.recover_journal_records(&self.journal_path, self.max_bytes)
        };
        let recovered = match result {
            Ok(records) => records,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return,
            Err(_) => {
                let mut state = self.lock_state();
                state.degraded = true;
                state.failures += 1;
                return;
            }
        };
        let (raw_records, invalid_records) = recovered;
        let mut state = self.lock_state();
        if invalid_records > 0 {
            state.degraded = true;
            state.failures += invalid_records;
        }
        // Index the primary queue once so recovery remains linear even when
        // every promotion was interrupted before sidecar publication.
        let mut positions = HashMap::new();
        if pending {
            for (index, record) in state.records.iter().enumerate() {
                positions.insert(record.record_id(), index);
            }
        }
        for raw in raw_records {
            let Some(record) =
                EvidenceRecord::from_json(&raw, &*self.deps.receipts, &*self.deps.composio)
            else {
                state.degraded = true;
                state.failures += 1;
                continue;
            };
            if pending {
                if !matches!(record, EvidenceRecord::CommandActivity(_)) {
                    state.degraded = true;
                    state.failures += 1;
                    continue;
                }
                // Promotion may have synced just before process death.
                if let Some(active) = state.durable.get(&record.record_id()) {
                    if active.serialized() == record.serialized() {
                        let id = record.record_id();
                        if let EvidenceRecord::CommandActivity(copy) = record {
                            if let Some(preview) = copy.invocation_preview {
                                if let Some(EvidenceRecord::CommandActivity(primary)) =
                                    state.durable.get_mut(&id)
                                {
                                    let chosen =
                                        primary.invocation_preview.get_or_insert(preview).clone();
                                    if let Some(&index) = positions.get(&id) {
                                        if let EvidenceRecord::CommandActivity(queued) =
                                            &mut state.records[index]
                                        {
                                            queued.invocation_preview = Some(chosen);
                                        }
                                    }
                                }
                            }
                        }
                        state.pending_activities.insert(id);
                    } else {
                        state.degraded = true;
                        state.failures += 1;
                    }
                    continue;
                }
            }
            if state.records.len() >= self.max_records
                || state.queued_bytes + record.payload_bytes() > self.max_bytes
            {
                state.degraded = true;
                state.failures += 1;
                continue;
            }
            if record.is_receipt() {
                let receipt_id = record.record_id();
                if state.receipt_seen.contains(&receipt_id) {
                    state.degraded = true;
                    state.failures += 1;
                    continue;
                }
                state.receipt_seen.insert(receipt_id.clone());
                state.receipt_seen_order.push_back(receipt_id);
            }
            if pending {
                if !state.pending_activities.insert(record.record_id()) {
                    continue;
                }
            } else {
                state.durable.insert(record.record_id(), record.clone());
            }
            state.queued_bytes += record.payload_bytes();
            state.records.push_back(record);
            state.recovered += 1;
        }
    }
}
