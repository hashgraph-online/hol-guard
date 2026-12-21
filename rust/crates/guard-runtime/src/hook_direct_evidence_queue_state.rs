//! In-memory direct hook evidence bookkeeping and legacy cursor authority.

use super::{
    DirectActivityProgress, QueuedRecord, MAX_QUEUED_BYTES, MAX_QUEUED_RECORDS, MAX_RECORD_BYTES,
};
use serde_json::Value;
use std::collections::{BTreeSet, VecDeque};

pub(super) struct QueueState {
    pub(super) records: VecDeque<QueuedRecord>,
    pub(super) bytes: usize,
    next_seq: u64,
    acked_through: u64,
    issued: BTreeSet<u64>,
    last_legacy_ack: Option<u64>,
    /// Worst-case records promised to a caller that already took a step only
    /// its receipt explains (see `reserve`).
    pub(super) reserved: usize,
}

impl QueueState {
    /// Only a cursor from an encoded page may settle legacy evidence.
    pub(super) fn acknowledge_issued(&mut self, through: u64) -> Vec<Value> {
        if !self.issued.contains(&through) {
            return Vec::new();
        }
        self.last_legacy_ack = Some(through);
        self.acknowledge(through)
    }

    pub(super) fn oldest_issued_cursor(&self) -> Option<u64> {
        self.issued.first().copied()
    }

    pub(super) fn is_issued_or_last_legacy_ack(&self, through: u64) -> bool {
        self.issued.contains(&through) || self.last_legacy_ack == Some(through)
    }

    /// Preserve outstanding cursors until acknowledged, including reordered
    /// replies. Never evict a cursor a supported client can still acknowledge.
    pub(super) fn note_issued(&mut self, through: u64) -> Result<(), String> {
        if through <= self.acked_through
            || self.issued.contains(&through)
            || self
                .records
                .front()
                .is_none_or(|record| record.seq > through)
        {
            return Ok(());
        }
        if self.issued.len() >= MAX_QUEUED_RECORDS {
            return Err("direct_hook_evidence_unhandled".to_owned());
        }
        self.issued.insert(through);
        Ok(())
    }

    pub(super) fn acknowledge(&mut self, through: u64) -> Vec<Value> {
        let mut settled = Vec::new();
        if through >= self.acked_through {
            self.acked_through = through;
            self.issued.retain(|issued| *issued > through);
            while self.records.front().is_some_and(|next| next.seq <= through) {
                let Some(next) = self.records.pop_front() else {
                    break;
                };
                self.bytes -= next.bytes;
                if next.native {
                    settled.push(next.record);
                }
            }
        }
        self.prune_obsolete_issued();
        settled
    }

    /// Native exact settlement may leave old issued cursors with no pending
    /// record under them. Such an acknowledgement can no longer remove
    /// evidence, so reclaim only those entries, never a live cursor.
    fn prune_obsolete_issued(&mut self) {
        if let Some(first) = self.records.front() {
            if self
                .issued
                .first()
                .is_some_and(|cursor| *cursor < first.seq)
            {
                self.issued = self.issued.split_off(&first.seq);
            }
        } else {
            self.issued.clear();
        }
    }

    /// Queue one encoded record, or hand it back when the queue is full.
    pub(super) fn push(
        &mut self,
        record: Value,
        bytes: usize,
        native: bool,
        activity: bool,
    ) -> Result<(), Value> {
        if !self.holds(bytes) {
            return Err(record);
        }
        self.append(record, bytes, native, activity);
        Ok(())
    }

    pub(super) fn holds(&self, bytes: usize) -> bool {
        self.records.len() + self.reserved < MAX_QUEUED_RECORDS
            && self.bytes + self.reserved * MAX_RECORD_BYTES + bytes <= MAX_QUEUED_BYTES
    }

    /// Queue one encoded record past the queue's limits.
    pub(super) fn append(&mut self, record: Value, bytes: usize, native: bool, activity: bool) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.bytes += bytes;
        self.records.push_back(QueuedRecord {
            seq,
            bytes,
            record,
            native,
            activity,
            activity_progress: DirectActivityProgress::default(),
        });
    }

    /// Drop the queued record `seq`, which the resident already wrote in
    /// full, so a page that fails behind it never writes it a second time.
    pub(super) fn forget(&mut self, seq: u64) {
        if let Some(index) = self.records.iter().position(|queued| queued.seq == seq) {
            if let Some(queued) = self.records.remove(index) {
                self.bytes = self.bytes.saturating_sub(queued.bytes);
                if index == 0 {
                    self.prune_obsolete_issued();
                }
            }
        }
    }

    /// Put `record` in place of the queued record `seq`, if it is still queued.
    pub(super) fn replace(&mut self, seq: u64, record: Value) {
        let Some(queued) = self.records.iter_mut().find(|queued| queued.seq == seq) else {
            return;
        };
        let bytes = serde_json::to_vec(&record).map_or(queued.bytes, |encoded| encoded.len());
        queued.record = record;
        self.bytes = (self.bytes - queued.bytes).saturating_add(bytes);
        queued.bytes = bytes;
    }

    pub(super) fn mark_activity_progress(&mut self, seq: u64, progress: DirectActivityProgress) {
        if let Some(queued) = self.records.iter_mut().find(|queued| queued.seq == seq) {
            queued.activity_progress = progress;
        }
    }

    /// Add `markers` to the queued record `seq`, if it is still queued.
    pub(super) fn mark(&mut self, seq: u64, markers: &[&str]) {
        let Some(queued) = self.records.iter_mut().find(|queued| queued.seq == seq) else {
            return;
        };
        let Some(fields) = queued.record.as_object_mut() else {
            return;
        };
        for marker in markers {
            fields.insert((*marker).to_owned(), Value::Bool(true));
        }
        let bytes =
            serde_json::to_vec(&queued.record).map_or(queued.bytes, |encoded| encoded.len());
        self.bytes = (self.bytes - queued.bytes).saturating_add(bytes);
        queued.bytes = bytes;
    }
}

impl Default for QueueState {
    fn default() -> Self {
        Self {
            records: VecDeque::new(),
            bytes: 0,
            next_seq: 1,
            acked_through: 0,
            issued: BTreeSet::new(),
            last_legacy_ack: None,
            reserved: 0,
        }
    }
}
