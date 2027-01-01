//! Evidence for hooks the resident answers directly.
//!
//! After a `PreToolUse` allow the daemon records the decision receipt and the
//! command activity, and observes the command line. A direct answer skips the
//! daemon, so the resident keeps those inputs here until the daemon drains
//! them over the resident channel and records them through its own writer.
//!
//! The queue lives in memory only, so raw tool input never reaches disk
//! outside the daemon's evidence writer. A record that does not fit makes the
//! hook take the daemon path rather than answer without its evidence. A page
//! stays queued until the daemon acknowledges its cursor, so a lost response
//! is sent again. Each queue names its own epoch, and an acknowledgement from
//! another epoch is ignored: a restarted resident numbers its records from
//! one again, and the daemon's cursor for the old resident must not drop them.
//! Each page also carries the queue's diagnostic hook counts, which the
//! daemon only logs.
//!
//! A paged record that carries a decision receipt also says whether the
//! receipt is one the native runtime accepts, checked here as the daemon's
//! own validation request would check it, so the daemon records it without
//! another resident request per hook.
//!
//! A plain relayed MCP call's record is never paged: the page's cursor passes
//! over it, and once the daemon acknowledges that cursor the resident writes
//! the call's receipt itself (see [`crate::mcp_relay_receipt`]). A receipt the
//! store cannot take goes back on the queue as an ordinary record, so the
//! daemon records it as it did before.
//!
//! A paged record whose receipt the resident has not written yet is recorded
//! before the page leaves, as the `record` module describes, and a record
//! that leaves the daemon nothing to record is then left off the page.

use crate::edge_receipt::DirectActivityProgress;
use crate::hook_direct_counters::DirectHookCounters;
use serde::Deserialize;
use serde_json::Value;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const HOOK_DIRECT_EVIDENCE_FEATURE: &str = "hook-direct-evidence-v1";
pub(crate) const HOOK_DIRECT_EVIDENCE_BATCH_FEATURE: &str = "hook-direct-evidence-batch-v1";
pub(crate) const UNIX_LEASE: &str = "hook-workspace-publication-lease-v1";
pub(crate) const WINDOWS_LEASE: &str = "hook-workspace-publication-lease-windows-v1";
const RECEIPT_VALID: &str = "receipt_valid";
const MAX_QUEUED_RECORDS: usize = 1_024;
const MAX_QUEUED_BYTES: usize = 8 * 1024 * 1024;
/// One drain page stays well under the resident response cap.
const MAX_DRAIN_BYTES: usize = 1536 * 1024;
pub(crate) const MAX_RECORD_BYTES: usize = 1024 * 1024;
/// The records [`DirectEvidenceQueue::has_headroom`] keeps free for hooks
/// that run concurrently with the one asking.
const HEADROOM_RECORDS: usize = 64;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookDirectEvidenceDrainRequestV1 {
    pub(crate) guard_home: String,
    #[serde(default)]
    pub(crate) max_records: Option<usize>,
    /// Drop queued records through this cursor. Absent on the first page.
    #[serde(default)]
    pub(crate) ack_through: Option<u64>,
    /// The epoch of the page that `ack_through` acknowledges.
    #[serde(default)]
    pub(crate) ack_epoch: Option<String>,
}

struct QueuedRecord {
    seq: u64,
    bytes: usize,
    record: Value,
    /// The resident writes this record's receipt itself, after the ack.
    native: bool,
    /// The bound daemon let the resident record this answer's activity.
    activity: bool,
    activity_progress: DirectActivityProgress,
}

/// A queued record copied onto a page.
struct Paged {
    seq: u64,
    record: Value,
    activity: bool,
    activity_progress: DirectActivityProgress,
}

/// What one drain request takes from the queue.
struct Peeked {
    records: Vec<Paged>,
    remaining: usize,
    through: Option<u64>,
    /// Acknowledged records whose receipts the resident writes.
    settled: Vec<Value>,
}

#[path = "hook_direct_evidence_queue_state.rs"]
mod queue_state;
use queue_state::QueueState;

fn unmarked(mut record: Value, markers: &[&str]) -> Value {
    if let Some(fields) = record.as_object_mut() {
        for marker in markers {
            fields.remove(*marker);
        }
    }
    record
}

pub(crate) struct DirectEvidenceQueue {
    epoch: String,
    state: Arc<Mutex<QueueState>>,
    counters: DirectHookCounters,
    /// Held while a drain records a page, so two drains never record the
    /// same record's activity, which the writer does not dedupe.
    recording: Mutex<()>,
    consumer: drain_ops::NativeEvidenceConsumer,
    producers: AtomicUsize,
}

/// A decision can enqueue evidence until it returns, including after the
/// publication it entered under is withdrawn.
pub(crate) struct EvidenceProducer<'a>(&'a AtomicUsize);

impl Drop for EvidenceProducer<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Returns acknowledged records whose receipts the resident could not write
/// to their queue, as records the daemon drains and records itself.
#[derive(Clone)]
pub(crate) struct Unwritten(Arc<Mutex<QueueState>>);

impl Unwritten {
    pub(crate) fn requeue(&self, records: Vec<Value>) {
        if records.is_empty() {
            return;
        }
        let Ok(mut state) = self.0.lock() else {
            return;
        };
        // These records left the queue with the ack that settled them, so
        // nothing else holds them: they go back even past the queue's limits,
        // which they already counted against. They return as daemon records
        // and are never settled again, so the queue holds at most its limits
        // plus one acknowledged run.
        for record in records {
            let Ok(encoded) = serde_json::to_vec(&record) else {
                continue;
            };
            state.append(record, encoded.len(), false, false);
        }
    }
}

impl Default for DirectEvidenceQueue {
    fn default() -> Self {
        static QUEUES: AtomicU64 = AtomicU64::new(0);
        let started = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        Self {
            epoch: format!(
                "{:x}-{started:x}-{:x}",
                std::process::id(),
                QUEUES.fetch_add(1, Ordering::Relaxed)
            ),
            state: Arc::new(Mutex::new(QueueState::default())),
            counters: DirectHookCounters::default(),
            recording: Mutex::new(()),
            consumer: drain_ops::NativeEvidenceConsumer::default(),
            producers: AtomicUsize::new(0),
        }
    }
}

impl DirectEvidenceQueue {
    /// The diagnostic counts of direct hooks since this queue started.
    pub(crate) fn counters(&self) -> &DirectHookCounters {
        &self.counters
    }

    /// Whether a worst-case record still fits with room to spare. A hook
    /// about to take a step the daemon would repeat if the hook were handed
    /// back asks this first, so a full queue defers before that step and not
    /// after it. It is a check, not a reservation: hooks running at the same
    /// time share the spare room.
    pub(crate) fn has_headroom(&self) -> bool {
        let Ok(state) = self.state.lock() else {
            return false;
        };
        state.records.len() + state.reserved + HEADROOM_RECORDS <= MAX_QUEUED_RECORDS
            && state.bytes + (state.reserved + 2) * MAX_RECORD_BYTES <= MAX_QUEUED_BYTES
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.records.len())
            .unwrap_or(0)
    }

    pub(crate) fn has_unsettled_work(&self) -> bool {
        self.producers.load(Ordering::SeqCst) != 0
            || self.state.lock().map_or(true, |state| {
                !state.records.is_empty() || state.reserved > 0
            })
    }

    /// Acquire before admission so shutdown cannot miss a producer paused
    /// between reading the ACK and offering its record.
    pub(crate) fn track_producer(&self) -> EvidenceProducer<'_> {
        self.producers.fetch_add(1, Ordering::SeqCst);
        EvidenceProducer(&self.producers)
    }

    /// Queue one record, or refuse it when the queue cannot hold it.
    pub(crate) fn offer(&self, record: Value) -> bool {
        self.try_offer(record).is_ok()
    }

    /// Queue a direct answer's record, which the drain records with
    /// `activity` as the bound daemon allowed it, or refuse it when the queue
    /// cannot hold it.
    pub(crate) fn offer_answer(&self, record: Value, activity: bool) -> bool {
        self.try_offer_with(record, activity).is_ok()
    }

    /// Queue one record, or hand it back when the queue cannot hold it.
    pub(crate) fn try_offer(&self, record: Value) -> Result<(), Value> {
        self.try_offer_with(record, false)
    }

    fn try_offer_with(&self, record: Value, activity: bool) -> Result<(), Value> {
        let Ok(encoded) = serde_json::to_vec(&record) else {
            return Err(record);
        };
        let bytes = encoded.len();
        if bytes > MAX_RECORD_BYTES {
            return Err(record);
        }
        let Ok(mut state) = self.state.lock() else {
            return Err(record);
        };
        let native = crate::mcp_relay_receipt::is_plain(&record);
        state.push(record, bytes, native, activity)
    }

    /// Where the resident returns receipts it could not write.
    pub(crate) fn unwritten(&self) -> Unwritten {
        Unwritten(Arc::clone(&self.state))
    }

    /// Queue one record, marking it with each leading marker in `markers`
    /// whose evidence `record_evidence` records first, in order; hand it back
    /// when the queue cannot hold it.
    ///
    /// `record_evidence` reads the record and says how many of its markers it
    /// recorded. The room check, the writes and the push share one lock, so
    /// evidence is recorded only for a record the queue takes. A marker goes
    /// when its write is refused or the marked record would not fit; the
    /// drain then submits that evidence itself, which the writer dedupes for a
    /// receipt. The drain records this answer's activity only with `activity`.
    pub(crate) fn try_offer_recorded_with_progress(
        &self,
        mut record: Value,
        markers: &[&str],
        activity: bool,
        record_evidence: impl FnOnce(&Value, bool) -> (usize, DirectActivityProgress),
    ) -> Result<(), Value> {
        let Ok(encoded) = serde_json::to_vec(&record) else {
            return Err(record);
        };
        let bytes = encoded.len();
        if bytes > MAX_RECORD_BYTES {
            return Err(record);
        }
        let Some(fields) = record.as_object_mut() else {
            return Err(record);
        };
        for marker in markers {
            fields.insert((*marker).to_owned(), Value::Bool(true));
        }
        let marked_bytes = serde_json::to_vec(&record).map_or(usize::MAX, |encoded| encoded.len());
        let Ok(mut state) = self.state.lock() else {
            return Err(unmarked(record, markers));
        };
        if !state.holds(bytes) {
            return Err(unmarked(record, markers));
        }
        let (recorded, progress) = if marked_bytes <= MAX_RECORD_BYTES && state.holds(marked_bytes)
        {
            // A later fast answer may not overtake an earlier retained activity.
            // This check shares the sequence-admission lock with the push.
            let activity_allowed = !state.records.iter().any(|queued| {
                queued
                    .activity_progress
                    .orders_activity(&queued.record, queued.activity)
            });
            let (count, progress) = record_evidence(&record, activity_allowed);
            (count.min(markers.len()), progress)
        } else {
            (0, DirectActivityProgress::default())
        };
        if recorded > 0 {
            // Its receipt is already written. The queue holds the record
            // without the markers left to the drain, so it is charged for
            // that encoding, which is no larger than the marked one.
            let record = unmarked(record, &markers[recorded..]);
            let kept_bytes =
                serde_json::to_vec(&record).map_or(marked_bytes, |encoded| encoded.len());
            state.append(record, kept_bytes, false, activity);
        } else {
            let record = unmarked(record, markers);
            let native = crate::mcp_relay_receipt::is_plain(&record);
            state.append(record, bytes, native, activity);
        }
        // A refused receipt may still establish native evidence ownership.
        // Keep progress even when no recorded marker was emitted.
        if let Some(queued) = state.records.back_mut() {
            queued.activity_progress = progress;
        }
        Ok(())
    }

    /// Acknowledge records the daemon already has, then copy the next page.
    ///
    /// Unacknowledged records stay queued. A lost response is therefore sent
    /// again instead of dropping evidence for an allow that already returned.
    /// The page's cursor passes over the resident's own records, which leave
    /// the queue with the acknowledgement that covers them.
    fn acknowledge_and_peek(
        &self,
        ack_through: Option<u64>,
        ack_epoch: Option<&str>,
        max_records: usize,
    ) -> Peeked {
        self.acknowledge_and_peek_with(ack_through, ack_epoch, max_records, false)
    }

    /// Peek a native commit page including records whose receipt the resident
    /// owns. Ordinary daemon pages skip those records and settle them on the
    /// acknowledgement. The native commit path must see them first so it can
    /// write their receipt before acknowledging the cursor.
    fn acknowledge_and_peek_for_commit(&self, max_records: usize) -> Peeked {
        let Ok(state) = self.state.lock() else {
            return Peeked {
                records: Vec::new(),
                remaining: 0,
                through: None,
                settled: Vec::new(),
            };
        };
        let candidates: Vec<_> = state
            .records
            .iter()
            .filter(|record| {
                record.native
                    || record.record.get("kind").and_then(Value::as_str) != Some("mcp_tool_call")
            })
            .collect();
        let native_count = candidates.iter().filter(|record| record.native).count();
        let ordinary_count = candidates.len();
        let selected: Vec<_> = if native_count == 0 {
            candidates.iter().copied().take(max_records).collect()
        } else {
            candidates
                .iter()
                .copied()
                .filter(|record| record.native)
                .take(max_records)
                .collect()
        };
        let selected_len = selected.len();
        let records = selected
            .into_iter()
            .map(|record| Paged {
                seq: record.seq,
                record: record.record.clone(),
                activity: record.activity,
                activity_progress: record.activity_progress,
            })
            .collect();
        Peeked {
            records,
            remaining: if native_count > 0 {
                native_count.saturating_sub(selected_len)
            } else {
                ordinary_count.saturating_sub(selected_len)
            },
            through: None,
            settled: Vec::new(),
        }
    }

    #[cfg(test)]
    fn note_page_issued(&self, through: Option<u64>) -> Result<(), String> {
        self.note_legacy_page_issued(through, &[])
    }

    /// Commit the cursor and legacy exposure together, after successful
    /// encoding and before releasing the recording lock. A later native
    /// source cannot assume what the consumer did with an issued page.
    fn note_legacy_page_issued(&self, through: Option<u64>, exposed: &[u64]) -> Result<(), String> {
        if let Some(through) = through {
            let mut state = self
                .state
                .lock()
                .map_err(|_| "direct_hook_evidence_unhandled".to_owned())?;
            state.note_issued(through)?;
            for queued in &mut state.records {
                if exposed.contains(&queued.seq) {
                    queued.activity_progress.legacy_exposed = true;
                }
            }
        }
        Ok(())
    }

    fn acknowledge_and_peek_with(
        &self,
        ack_through: Option<u64>,
        ack_epoch: Option<&str>,
        max_records: usize,
        include_native: bool,
    ) -> Peeked {
        let Ok(mut state) = self.state.lock() else {
            return Peeked {
                records: Vec::new(),
                remaining: 0,
                through: None,
                settled: Vec::new(),
            };
        };
        let settled = ack_through
            .filter(|_| ack_epoch == Some(self.epoch.as_str()))
            .map_or_else(Vec::new, |through| state.acknowledge_issued(through));
        // Only records the daemon receives count toward its page, so a run of
        // the resident's own records never yields an empty page with more
        // queued behind it: the queue's own bound limits the scan.
        let mut taken = Vec::new();
        let mut scanned = 0;
        let mut page_bytes = 0;
        let mut through = None;
        for next in &state.records {
            if taken.len() >= max_records {
                break;
            }
            if include_native || !next.native {
                if !taken.is_empty() && page_bytes + next.bytes > MAX_DRAIN_BYTES {
                    break;
                }
                page_bytes += next.bytes;
                taken.push(Paged {
                    seq: next.seq,
                    record: next.record.clone(),
                    activity: next.activity,
                    activity_progress: next.activity_progress,
                });
            }
            scanned += 1;
            through = Some(next.seq);
        }
        Peeked {
            records: taken,
            remaining: state.records.len().saturating_sub(scanned),
            through,
            settled,
        }
    }
}

#[path = "hook_direct_evidence_drain.rs"]
mod drain_ops;
#[cfg(test)]
pub(crate) use drain_ops::commit_test_batch;
#[cfg(test)]
pub(crate) use drain_ops::drain;
#[cfg(windows)]
pub(crate) use drain_ops::WINDOWS_EVIDENCE_CONSUMER_FEATURE;
pub(crate) use drain_ops::{
    commit_page, drain_managed, legacy_observation, HookDirectEvidenceCommitRequestV1,
    HOOK_DIRECT_EVIDENCE_HEALTH_ACK_FEATURE, HOOK_DIRECT_EVIDENCE_HEALTH_FEATURE,
    HOOK_DIRECT_EVIDENCE_HEALTH_TRANSITION_FEATURE, HOOK_DIRECT_EVIDENCE_OBSERVATION_FEATURE,
    HOOK_DIRECT_EVIDENCE_POLL_FEATURE, HOOK_DIRECT_EVIDENCE_RECOVERY_FEATURE,
    HOOK_DIRECT_EVIDENCE_SCHEDULED_RECOVERY_FEATURE,
    HOOK_DIRECT_EVIDENCE_SHUTDOWN_RECOVERY_FEATURE,
    HOOK_DIRECT_EVIDENCE_SHUTDOWN_RECOVERY_V2_FEATURE,
};
pub(crate) use drain_ops::{delivery_plan, worker, worker_post};
#[cfg(any(unix, windows))]
pub(crate) use drain_ops::{
    start_native_consumer, HOOK_DIRECT_EVIDENCE_CANDIDATE_SHUTDOWN_WAIT_FEATURE,
    HOOK_DIRECT_EVIDENCE_CONSUMER_FEATURE, HOOK_DIRECT_EVIDENCE_SCHEDULED_OBSERVATION_FEATURE,
    HOOK_DIRECT_EVIDENCE_SHUTDOWN_WAIT_FEATURE,
};

#[cfg(test)]
#[path = "hook_direct_evidence_cursor_tests.rs"]
mod cursor_tests;
#[path = "hook_direct_evidence_notice.rs"]
pub(crate) mod notice;
#[path = "hook_direct_evidence_record.rs"]
mod record;
#[cfg(test)]
#[path = "hook_direct_evidence_tests.rs"]
mod tests;

#[path = "hook_direct_evidence_reserve.rs"]
mod reserve;
