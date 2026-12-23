//! Retire only previously issued legacy pages across native publication.

use super::{
    check_receipt_flags, encode, DirectEvidenceQueue, HookDirectEvidenceDrainRequestV1, Paged,
    DEFAULT_DRAIN_RECORDS, UNHANDLED,
};
use crate::mcp_relay_receipt;
use serde_json::{json, Value};
use std::path::Path;

/// The caller holds the consumer gate. No new legacy ownership or cursor may
/// be established while native publication is active. An already-issued
/// cursor remains usable until the old client acknowledges its records, even
/// when publication changed after the response was encoded or lost.
pub(super) fn drain_issued(
    request: &HookDirectEvidenceDrainRequestV1,
    queue: &DirectEvidenceQueue,
    writer_source: Option<&str>,
) -> Result<Vec<u8>, String> {
    let _recording = queue.recording.lock().map_err(|_| UNHANDLED.to_owned())?;
    let max_records = request
        .max_records
        .unwrap_or(DEFAULT_DRAIN_RECORDS)
        .clamp(1, DEFAULT_DRAIN_RECORDS);
    let (through, remaining, mut paged, settled, exceeds_bound) = {
        let mut state = queue.state.lock().map_err(|_| UNHANDLED.to_owned())?;
        let ack = request.ack_through.filter(|cursor| {
            request.ack_epoch.as_deref() == Some(queue.epoch.as_str())
                && state.is_issued_or_last_legacy_ack(*cursor)
        });
        if state.oldest_issued_cursor().is_none() && ack.is_none() {
            return Err("direct_hook_evidence_native_consumer".to_owned());
        }
        let settled = ack.map_or_else(Vec::new, |cursor| state.acknowledge_issued(cursor));
        let through = state.oldest_issued_cursor();
        let mut paged = Vec::new();
        let mut exceeds_bound = false;
        for item in state
            .records
            .iter()
            .take_while(|item| through.is_some_and(|cursor| item.seq <= cursor))
        {
            if !item.activity_progress.legacy_exposed {
                continue;
            }
            // This is a subset of an actual previously encoded page, not
            // a newly sized page. Stored evidence markers can have increased
            // its charged bytes since the original page was selected.
            if paged.len() >= max_records {
                exceeds_bound = true;
                break;
            }
            paged.push(Paged {
                seq: item.seq,
                record: item.record.clone(),
                activity: item.activity,
                activity_progress: item.activity_progress,
            });
        }
        let remaining = state
            .records
            .iter()
            .filter(|item| through.is_none_or(|cursor| item.seq > cursor))
            .count();
        (through, remaining, paged, settled, exceeds_bound)
    };
    mcp_relay_receipt::write_detached(&request.guard_home, settled, queue.unwritten());
    if exceeds_bound {
        // Never return an acknowledgment cursor for a truncated replay, or
        // issue a new cursor to subdivide the old client's owned prefix.
        return Err(UNHANDLED.to_owned());
    }
    check_receipt_flags(&mut paged);
    let store_fatal = writer_source
        .filter(|_| !request.guard_home.is_empty())
        .and_then(|_| {
            crate::hook_evidence_writer_op::drained_fatal(Path::new(&request.guard_home))
        });
    let sequences: Vec<u64> = paged.iter().map(|item| item.seq).collect();
    let records: Vec<Value> = paged.into_iter().map(|item| item.record).collect();
    encode(
        json!({
            "schema": "guard-hook-direct-evidence.v1",
            "epoch": queue.epoch,
            "records": records,
            "sequences": sequences,
            "remaining": remaining,
            "through": through,
            "counters": queue.counters.snapshot(),
        }),
        store_fatal,
    )
}
