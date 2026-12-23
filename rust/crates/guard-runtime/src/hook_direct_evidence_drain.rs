//! Native drain and acknowledgment of direct hook evidence.

use std::path::Path;
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

use serde::Deserialize;
use serde_json::{json, Value};

use super::{record, DirectEvidenceQueue, HookDirectEvidenceDrainRequestV1, Paged, RECEIPT_VALID};
use crate::mcp_relay_receipt;

#[path = "hook_direct_evidence_legacy_handoff.rs"]
mod legacy_handoff;

#[path = "hook_direct_evidence_batch.rs"]
mod batch_outcome;
#[cfg(test)]
use batch_outcome::commit_batch;
use batch_outcome::CommittedPage;

#[path = "hook_direct_evidence_commit.rs"]
mod commit;
pub(crate) use commit::commit_page;

#[path = "hook_direct_evidence_delivery.rs"]
mod delivery;
pub(crate) use delivery::delivery_plan;

#[path = "hook_direct_evidence_observation.rs"]
mod observation;
pub(crate) use observation::legacy_observation;

#[path = "hook_direct_evidence_consumer.rs"]
mod consumer;
#[cfg(any(unix, windows))]
pub(crate) use consumer::start_native_consumer;
pub(crate) use consumer::NativeEvidenceConsumer;

const DEFAULT_DRAIN_RECORDS: usize = 256;
const MAX_BATCH_MS: u64 = 2_000;
const UNHANDLED: &str = "direct_hook_evidence_unhandled";
pub(crate) const HOOK_DIRECT_EVIDENCE_HEALTH_FEATURE: &str = "hook-direct-evidence-health-v1";
pub(crate) const HOOK_DIRECT_EVIDENCE_HEALTH_ACK_FEATURE: &str =
    "hook-direct-evidence-health-ack-v1";
pub(crate) const HOOK_DIRECT_EVIDENCE_RECOVERY_FEATURE: &str = "hook-direct-evidence-recovery-v1";
pub(crate) const HOOK_DIRECT_EVIDENCE_SHUTDOWN_RECOVERY_FEATURE: &str =
    "hook-direct-evidence-shutdown-recovery-v1";
pub(crate) const HOOK_DIRECT_EVIDENCE_SHUTDOWN_RECOVERY_V2_FEATURE: &str =
    "hook-direct-evidence-shutdown-recovery-v2";
pub(crate) const HOOK_DIRECT_EVIDENCE_SCHEDULED_RECOVERY_FEATURE: &str =
    "hook-direct-evidence-scheduled-recovery-v1";
pub(crate) const HOOK_DIRECT_EVIDENCE_OBSERVATION_FEATURE: &str =
    "hook-direct-evidence-observation-v1";
pub(crate) const HOOK_DIRECT_EVIDENCE_HEALTH_TRANSITION_FEATURE: &str =
    "hook-direct-evidence-health-transition-v1";
pub(crate) const HOOK_DIRECT_EVIDENCE_POLL_FEATURE: &str = "hook-direct-evidence-poll-v1";
const MAX_IDLE_POLL: Duration = Duration::from_secs(2);
const IDLE_MULTIPLIER: u32 = 2;
#[cfg(any(unix, windows))]
pub(crate) const HOOK_DIRECT_EVIDENCE_CONSUMER_FEATURE: &str = "hook-direct-evidence-consumer-v1";
pub(crate) const HOOK_DIRECT_EVIDENCE_SCHEDULED_OBSERVATION_FEATURE: &str =
    "hook-direct-evidence-scheduled-observation-v1";
pub(crate) const HOOK_DIRECT_EVIDENCE_SHUTDOWN_WAIT_FEATURE: &str =
    "hook-direct-evidence-shutdown-wait-v1";
pub(crate) const HOOK_DIRECT_EVIDENCE_CANDIDATE_SHUTDOWN_WAIT_FEATURE: &str =
    "hook-direct-evidence-candidate-shutdown-wait-v1";
#[cfg(windows)]
pub(crate) const WINDOWS_EVIDENCE_CONSUMER_FEATURE: &str =
    "hook-direct-evidence-consumer-windows-v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookDirectEvidenceCommitRequestV1 {
    pub(crate) guard_home: String,
    batch: Batch,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    budget_ms: u64,
    shutdown: bool,
    #[serde(default)]
    observe_only: bool,
    #[serde(default)]
    store_fatal_ack: Option<FatalAcknowledgement>,
    #[serde(default)]
    store_fatal_check: Option<FatalAcknowledgement>,
    #[serde(default)]
    recover_store: bool,
    #[serde(default)]
    wait_for_quiescence: bool,
    #[serde(default)]
    consumer: Option<ConsumerPublication>,
    #[serde(default)]
    consumer_candidates: Option<ConsumerCandidates>,
    #[serde(default)]
    observation: Option<observation::Observation>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsumerPublication {
    resident_generation: u64,
    publication: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsumerCandidates {
    attempted: String,
    #[serde(default)]
    previous: Option<String>,
    #[serde(default)]
    resident_generation: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FatalAcknowledgement {
    epoch: String,
    id: String,
}

pub(crate) fn drain_managed(
    request: &HookDirectEvidenceDrainRequestV1,
    store: &crate::policy_store::PolicySnapshotStore,
) -> Result<Vec<u8>, String> {
    let queue = store.direct_evidence();
    let _consumer = queue.consumer.legacy_exclusive()?;
    if store.evidence_consumer_publication().is_some() {
        return legacy_handoff::drain_issued(
            request,
            queue,
            store.direct_lane_writer_source().as_deref(),
        );
    }
    drain(request, queue, store.direct_lane_writer_source().as_deref())
}

pub(crate) fn drain(
    request: &HookDirectEvidenceDrainRequestV1,
    queue: &DirectEvidenceQueue,
    writer_source: Option<&str>,
) -> Result<Vec<u8>, String> {
    let max_records = request
        .max_records
        .unwrap_or(DEFAULT_DRAIN_RECORDS)
        .clamp(1, DEFAULT_DRAIN_RECORDS);
    let recording = queue
        .recording
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let peeked = queue.acknowledge_and_peek(
        request.ack_through,
        request.ack_epoch.as_deref(),
        max_records,
    );
    let home = &request.guard_home;
    mcp_relay_receipt::write_detached(home, peeked.settled, queue.unwritten());
    let mut paged = peeked.records;
    let store_fatal = record_page(queue, home, writer_source, &mut paged)?;
    let mut through = peeked.through;
    let mut remaining = peeked.remaining;
    if let Some(blocked) = paged.iter().position(|item| {
        let progress = item.activity_progress;
        !progress.legacy_exposed
            && (progress.partial_post(&item.record, item.activity)
                || (progress.native_owned && record::needs_work(item, home)))
    }) {
        // The old client must never acquire unresolved native evidence,
        // including after source loss. It may still receive the earlier
        // prefix it already owns (or other safe records), with a cursor
        // restricted to that prefix; nothing after the barrier is covered.
        let blocked_seq = paged[blocked].seq;
        paged.truncate(blocked);
        let state = queue.state.lock().map_err(|_| UNHANDLED.to_owned())?;
        // Settled records may have been omitted from `paged`. Their safe
        // cursor must still be sent, even if the emitted prefix is empty;
        // otherwise a bound no-activity predecessor could never retire.
        let safe_through = state
            .records
            .iter()
            .take_while(|item| item.seq < blocked_seq)
            .last()
            .map(|item| item.seq);
        let Some(last) = safe_through else {
            drop(state);
            return blocked_legacy_page(queue, store_fatal);
        };
        through = Some(last);
        remaining = state.records.iter().filter(|item| item.seq > last).count();
    }
    let sequences: Vec<u64> = paged.iter().map(|paged| paged.seq).collect();
    let records: Vec<Value> = paged.into_iter().map(|paged| paged.record).collect();
    let encoded = encode(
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
    )?;
    queue.note_legacy_page_issued(through, &sequences)?;
    drop(recording);
    Ok(encoded)
}

/// A health-only wire page cannot acknowledge any evidence. Older readers
/// accept an empty record list and absent cursor, report the fatal, and stop
/// this wake; the resident retains every unfinished record for another poll.
fn blocked_legacy_page(
    queue: &DirectEvidenceQueue,
    store_fatal: Option<Value>,
) -> Result<Vec<u8>, String> {
    if !store_fatal.as_ref().is_some_and(Value::is_object) {
        return Err(UNHANDLED.to_owned());
    }
    encode(
        json!({
            "schema": "guard-hook-direct-evidence.v1",
            "epoch": queue.epoch,
            "records": [],
            "sequences": [],
            "remaining": queue.pending_len(),
            "through": null,
            "counters": queue.counters.snapshot(),
        }),
        store_fatal,
    )
}

fn acknowledge<'a>(
    store: &crate::policy_store::PolicySnapshotStore,
    batch: &'a Batch,
) -> Option<&'a str> {
    let queue = store.direct_evidence();
    if let Some(ack) = &batch.store_fatal_ack {
        (ack.epoch == queue.epoch
            && crate::hook_evidence_writer_op::acknowledge_drained_fatal(
                store.guard_home(),
                &ack.id,
            ))
        .then_some(ack.id.as_str())
    } else {
        None
    }
}

fn note_counters(home: &Path, queue: &DirectEvidenceQueue) {
    crate::daemon_edge::note_resident_hook_counters(home, &queue.epoch, &queue.counters.snapshot());
}

#[cfg(test)]
pub(crate) fn commit_test_batch(
    home: &str,
    queue: &DirectEvidenceQueue,
    writer_source: Option<&str>,
) -> Result<Vec<u8>, String> {
    commit_batch(
        false,
        Instant::now() + Duration::from_millis(MAX_BATCH_MS),
        || commit_queued(home, queue, writer_source),
    )
    .and_then(|outcome| outcome.into_wire(queue, None))
}

fn commit_queued(
    home: &str,
    queue: &DirectEvidenceQueue,
    writer_source: Option<&str>,
) -> Result<CommittedPage, String> {
    let recording = queue
        .recording
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let peeked = queue.acknowledge_and_peek_for_commit(DEFAULT_DRAIN_RECORDS);
    let mut paged = peeked.records;
    let paged_count = paged.len();
    let settle_individually = paged
        .iter()
        .any(|item| !mcp_relay_receipt::is_plain(&item.record));
    let selected_sequences: Vec<u64> = paged.iter().map(|item| item.seq).collect();
    let store_fatal = record_page(queue, home, writer_source, &mut paged)?;
    if let Some(item) = paged.iter().find(|item| {
        item.record.get("kind").and_then(Value::as_str) == Some("mcp_tool_call")
            && !mcp_relay_receipt::is_plain(&item.record)
    }) {
        let code = mcp_relay_receipt::rejection_code(&item.record);
        return Err(format!("mcp_relay_record_not_plain:{code}"));
    }
    if settle_individually {
        // Ordinary records are settled by sequence so skipped relay records
        // stay queued ahead of any evidence that was handled here.
        let mut state = queue.state.lock().map_err(|_| UNHANDLED.to_owned())?;
        paged.retain(|item| {
            let keep = mcp_relay_receipt::is_plain(&item.record) || record::needs_work(item, home);
            if !keep {
                state.forget(item.seq);
            }
            keep
        });
        for sequence in selected_sequences {
            if !paged.iter().any(|item| item.seq == sequence) {
                state.forget(sequence);
            }
        }
    }
    // A mixed page can contain ordinary direct-hook records that still need
    // the daemon writer after the resident has committed its relay receipts.
    // Those records stay queued while the committed relay records are already
    // forgotten by `keep_handed_back`.
    if has_unfinished_records(&paged, home) {
        let progressed = paged_count.saturating_sub(paged.len());
        if progressed == 0 {
            return Err(UNHANDLED.to_owned());
        }
        return Ok(CommittedPage {
            record_count: progressed,
            remaining: queue.pending_len(),
            store_fatal,
        });
    }
    // The commit page included resident-owned records so `record_page` could
    // write them. Acknowledging the cursor is therefore sufficient. Do not
    // send those records through the detached writer a second time.
    if let Some(through) = peeked.through {
        let _ = queue
            .state
            .lock()
            .map_err(|_| UNHANDLED.to_owned())?
            .acknowledge(through);
    }
    let settled = Vec::new();
    let record_count = paged_count + settled.len();
    // The client only receives aggregate diagnostics after the commit has
    // acknowledged the page.
    mcp_relay_receipt::write_detached(home, settled, queue.unwritten());
    drop(recording);
    Ok(CommittedPage {
        record_count,
        remaining: peeked.remaining,
        store_fatal,
    })
}

fn check_receipt_flags(paged: &mut [Paged]) {
    for item in paged.iter_mut() {
        if let Some(receipt) = item
            .record
            .get("receipt")
            .filter(|receipt| receipt.is_object())
        {
            let valid = crate::edge::standalone_receipt(receipt, &Value::Null);
            item.record[RECEIPT_VALID] = Value::Bool(valid);
        }
    }
}

fn record_page(
    queue: &DirectEvidenceQueue,
    home: &str,
    writer_source: Option<&str>,
    paged: &mut Vec<Paged>,
) -> Result<Option<Value>, String> {
    check_receipt_flags(paged);
    let Some(source) = writer_source.filter(|_| !home.is_empty()) else {
        // Relayed MCP records own their Rust receipt and review-row writer.
        // They can be committed without the daemon's command-activity source,
        // which is absent in short-lived relay-only workers.
        write_plain(queue, home, paged, mcp_relay_receipt::write_indexed)?;
        return Ok(None);
    };
    // Claim native evidence before any submission attempt, even when the
    // writer cannot start. Preserve that claim across a later source loss.
    // A sequence previously exposed to a legacy cursor stays with its client.
    {
        let mut state = queue.state.lock().map_err(|_| UNHANDLED.to_owned())?;
        for item in paged.iter_mut() {
            if !item.activity_progress.legacy_exposed && record::needs_work(item, home) {
                item.activity_progress.native_owned = true;
                state.mark_activity_progress(item.seq, item.activity_progress);
            }
        }
    }
    let fatal = record::leftovers(queue, home, source, paged);
    record::drop_settled(paged, home);
    // A plain receipt that the detached writer returned stays queued until
    // its retry succeeds.
    write_plain(queue, home, paged, mcp_relay_receipt::write_indexed)?;
    Ok(fatal)
}

/// Write the page's plain relay receipts, then settle the queue against what
/// the writer handed back before reporting a partial write. The bookkeeping
/// `keep_handed_back` does is what keeps a written receipt from being written
/// twice, so it must run even when the page ends in an error: a retry of the
/// surviving records must not save a remembered allow or write a receipt
/// again.
fn write_plain(
    queue: &DirectEvidenceQueue,
    home: &str,
    paged: &mut Vec<Paged>,
    write: impl FnOnce(&str, Vec<(u64, Value)>) -> Vec<(u64, Value)>,
) -> Result<(), String> {
    let plain: Vec<_> = paged
        .iter()
        .filter(|item| {
            !item.activity_progress.legacy_exposed && mcp_relay_receipt::is_plain(&item.record)
        })
        .map(|item| (item.seq, item.record.clone()))
        .collect();
    if plain.is_empty() {
        return Ok(());
    }
    let unwritten = write(home, plain);
    let unwritten_count = unwritten.len();
    keep_handed_back(queue, paged, &unwritten);
    if unwritten_count > 0 {
        return Err(format!("mcp_relay_receipt_unwritten:{unwritten_count}"));
    }
    Ok(())
}

/// Keep the plain records the writer handed back, each in the form it came
/// back in. A remembered record whose allow was saved returns without its
/// flag, and its queued copy loses the flag too, so a later drain retries
/// only the receipt and never saves the allow a second time. A record the
/// writer finished leaves the queue now: a later record on the same page may
/// still fail the page, and the retry must not save its allow or write its
/// receipt again.
fn keep_handed_back(
    queue: &DirectEvidenceQueue,
    paged: &mut Vec<Paged>,
    unwritten: &[(u64, Value)],
) {
    let mut state = queue.state.lock().ok();
    paged.retain_mut(|item| {
        if item.activity_progress.legacy_exposed || !mcp_relay_receipt::is_plain(&item.record) {
            return true;
        }
        let Some(record) =
            mcp_relay_receipt::remember::handed_back_with_sequence(item.seq, unwritten)
        else {
            if let Some(state) = state.as_mut() {
                state.forget(item.seq);
            }
            return false;
        };
        if record != item.record {
            if let Some(state) = state.as_mut() {
                state.replace(item.seq, record.clone());
            }
            item.record = record;
        }
        true
    });
}

fn has_unfinished_records(paged: &[Paged], home: &str) -> bool {
    paged
        .iter()
        .any(|item| mcp_relay_receipt::is_plain(&item.record) || record::needs_work(item, home))
}

fn encode(mut page: Value, store_fatal: Option<Value>) -> Result<Vec<u8>, String> {
    if let Some(fatal) = store_fatal.filter(|fatal| !fatal.is_null()) {
        page["store_fatal"] = fatal;
    }
    serde_json::to_vec(&page).map_err(|_| "direct_hook_evidence_encoding_failed".to_owned())
}

#[cfg(test)]
#[path = "hook_direct_evidence_page_tests.rs"]
mod tests;
