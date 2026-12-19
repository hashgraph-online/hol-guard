//! Native drain and acknowledgment of direct hook evidence.

use std::path::Path;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};

use super::{record, DirectEvidenceQueue, HookDirectEvidenceDrainRequestV1, Paged, RECEIPT_VALID};
use crate::hook_evidence_writer_op::{drained_writer_health, DrainedWriterHealth};
use crate::mcp_relay_receipt;

#[path = "hook_direct_evidence_batch.rs"]
mod batch_outcome;
#[cfg(test)]
use batch_outcome::commit_batch;
use batch_outcome::{commit_while, CommittedPage};

#[path = "hook_direct_evidence_observation.rs"]
mod observation;

#[path = "hook_direct_evidence_consumer.rs"]
mod consumer;
#[cfg(any(unix, windows))]
pub(crate) use consumer::start_native_consumer;
pub(crate) use consumer::NativeEvidenceConsumer;
use consumer::{AttemptError, ConsumerReply};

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
#[cfg(any(unix, windows))]
pub(crate) const HOOK_DIRECT_EVIDENCE_CONSUMER_FEATURE: &str = "hook-direct-evidence-consumer-v1";
#[cfg(any(unix, windows))]
pub(crate) const HOOK_DIRECT_EVIDENCE_SCHEDULED_OBSERVATION_FEATURE: &str =
    "hook-direct-evidence-scheduled-observation-v1";
#[cfg(any(unix, windows))]
pub(crate) const HOOK_DIRECT_EVIDENCE_SHUTDOWN_WAIT_FEATURE: &str =
    "hook-direct-evidence-shutdown-wait-v1";
#[cfg(any(unix, windows))]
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
        return Err("direct_hook_evidence_native_consumer".to_owned());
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
    drop(recording);
    let sequences: Vec<u64> = paged.iter().map(|paged| paged.seq).collect();
    let records: Vec<Value> = paged.into_iter().map(|paged| paged.record).collect();
    encode(
        json!({
            "schema": "guard-hook-direct-evidence.v1",
            "epoch": queue.epoch,
            "records": records,
            "sequences": sequences,
            "remaining": peeked.remaining,
            "through": peeked.through,
            "counters": queue.counters.snapshot(),
        }),
        store_fatal,
    )
}

pub(crate) fn commit_page(
    request: &HookDirectEvidenceCommitRequestV1,
    store: &crate::policy_store::PolicySnapshotStore,
) -> Result<Vec<u8>, String> {
    let queue = store.direct_evidence();
    let batch = &request.batch;
    if !(1..=MAX_BATCH_MS).contains(&batch.budget_ms) {
        return Err("direct_hook_evidence_batch_budget_invalid".to_owned());
    }
    if batch.wait_for_quiescence
        && (!batch.shutdown
            || !batch.recover_store
            || batch.observe_only
            || batch.consumer.is_some() == batch.consumer_candidates.is_some()
            || batch.store_fatal_check.is_some()
            || batch.store_fatal_ack.is_some())
    {
        return Err("direct_hook_evidence_shutdown_wait_invalid".to_owned());
    }
    if batch.store_fatal_check.is_some()
        && (batch.observe_only
            || (batch.consumer.is_none() && batch.consumer_candidates.is_none())
            || batch.store_fatal_ack.is_some())
    {
        return Err("direct_hook_evidence_health_check_invalid".to_owned());
    }
    if batch.recover_store
        && ((batch.consumer.is_none() && batch.consumer_candidates.is_none())
            || (batch.store_fatal_check.is_none()
                && (!batch.shutdown || batch.store_fatal_ack.is_some())))
    {
        return Err("direct_hook_evidence_recovery_request_invalid".to_owned());
    }
    if batch.observe_only {
        store.require_guard_home(&request.guard_home)?;
        if batch.shutdown
            || batch.consumer.is_some()
            || batch.consumer_candidates.is_some()
            || batch.store_fatal_ack.is_some()
        {
            return Err("direct_hook_evidence_observation_invalid".to_owned());
        }
        return batch_outcome::CommittedBatch::default().into_wire_with_consumer(
            queue,
            None,
            None,
            Some(batch),
        );
    }
    let deadline = Instant::now() + Duration::from_millis(batch.budget_ms);
    if let Some(candidates) = &batch.consumer_candidates {
        store.require_guard_home(&request.guard_home)?;
        if !batch.shutdown || batch.consumer.is_some() {
            return Err("direct_hook_evidence_consumer_candidates_invalid".to_owned());
        }
        let generation = store.evidence_consumer_generation();
        let stale_generation = match candidates.resident_generation {
            Some(claimed) => batch.recover_store && claimed != generation,
            None => batch.wait_for_quiescence,
        };
        if stale_generation {
            return Err("direct_hook_evidence_consumer_stale".to_owned());
        }
        if let Some(publication) = store.evidence_consumer_publication() {
            if publication != candidates.attempted
                && candidates.previous.as_deref() != Some(publication.as_str())
            {
                return Err("direct_hook_evidence_consumer_stale".to_owned());
            }
            let accepted = ConsumerPublication {
                resident_generation: generation,
                publication,
            };
            return queue.consumer.request(store, &accepted, batch, deadline);
        }
        // A legacy writer needs an exact generation before sealing its queue.
        if candidates.resident_generation != Some(generation) {
            return Err("direct_hook_evidence_consumer_stale".to_owned());
        }
    }
    if let Some(publication) = &batch.consumer {
        store.require_guard_home(&request.guard_home)?;
        return queue.consumer.request(store, publication, batch, deadline);
    }
    if batch.store_fatal_ack.is_some() {
        store.require_guard_home(&request.guard_home)?;
    }
    let reply =
        NativeEvidenceConsumer::settle_unmanaged(batch.wait_for_quiescence, deadline, || {
            commit_unmanaged_page(request, store, deadline)
        })?;
    reply
        .outcome
        .into_wire_with_consumer(queue, reply.acknowledged.as_deref(), None, Some(batch))
}

fn commit_unmanaged_page(
    request: &HookDirectEvidenceCommitRequestV1,
    store: &crate::policy_store::PolicySnapshotStore,
    deadline: Instant,
) -> Result<ConsumerReply, AttemptError> {
    let batch = &request.batch;
    let queue = store.direct_evidence();
    let mut consumer = queue
        .consumer
        .exclusive_until(deadline)
        .map_err(AttemptError::Admission)?;
    let native = store.evidence_consumer_publication().is_some();
    if native && batch.shutdown {
        return Err(AttemptError::Admission(
            "direct_hook_evidence_native_consumer".to_owned(),
        ));
    }
    let legacy_seal = if batch.consumer_candidates.is_some() {
        Some(
            store
                .seal_legacy_evidence_for_shutdown()
                .map_err(|error| AttemptError::Admission(error.code().to_owned()))?,
        )
    } else {
        None
    };
    let recovered = legacy_seal.as_ref().and_then(|seal| {
        queue
            .consumer
            .recover_legacy_shutdown(store, seal.as_ref(), batch, &mut consumer, deadline)
    });
    let acknowledged = if native {
        None
    } else {
        recovered
            .as_deref()
            .or_else(|| acknowledge(store, batch))
            .or_else(|| queue.consumer.healthy_acknowledgement(store, batch))
    };
    // A relay's response-to-inbox barrier settles already queued evidence
    // even if a refresh has withdrawn the publication. It shares the gate
    // with the scheduler and final flush.
    let mut outcome = commit_while(batch.shutdown, deadline, || {
        if legacy_seal
            .as_ref()
            .is_some_and(|seal| !store.legacy_evidence_seal_holds(seal.as_ref()))
        {
            return Ok(None);
        }
        if batch.shutdown && store.evidence_consumer_publication().is_some() {
            return Ok(None);
        }
        commit_queued(
            &request.guard_home,
            queue,
            store.direct_lane_writer_source().as_deref(),
        )
        .map(Some)
    })
    .map_err(AttemptError::Commit)?;
    let mut writer_health_busy = false;
    outcome.legacy_quiesced = legacy_seal.as_ref().map(|seal| {
        writer_health_busy = match drained_writer_health(store.guard_home()) {
            DrainedWriterHealth::Observed(fatal) => {
                if outcome.store_fatal.is_none() {
                    outcome.store_fatal = fatal.filter(|fatal| !fatal.is_null());
                }
                false
            }
            DrainedWriterHealth::Busy => true,
        };
        !writer_health_busy
            && outcome.failure.is_none()
            && outcome.store_fatal.is_none()
            && !queue.has_unsettled_work()
            && store.legacy_evidence_seal_holds(seal.as_ref())
    });
    outcome.native_totals = queue.consumer.legacy_totals();
    let quiesced = outcome.legacy_quiesced == Some(true);
    note_counters(Path::new(&request.guard_home), queue);
    Ok(ConsumerReply {
        outcome,
        acknowledged: acknowledged.map(str::to_owned),
        quiesced,
        writer_health_busy,
    })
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

fn record_page(
    queue: &DirectEvidenceQueue,
    home: &str,
    writer_source: Option<&str>,
    paged: &mut Vec<Paged>,
) -> Result<Option<Value>, String> {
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
    let Some(source) = writer_source.filter(|_| !home.is_empty()) else {
        // Relayed MCP records own their Rust receipt and review-row writer.
        // They can be committed without the daemon's command-activity source,
        // which is absent in short-lived relay-only workers.
        write_plain(queue, home, paged, mcp_relay_receipt::write_indexed)?;
        return Ok(None);
    };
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
        .filter(|item| mcp_relay_receipt::is_plain(&item.record))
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
        if !mcp_relay_receipt::is_plain(&item.record) {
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
mod tests {
    use super::*;

    #[test]
    fn a_queued_record_handed_back_without_its_flag_loses_the_flag_in_the_queue() {
        let queue = DirectEvidenceQueue::default();
        let mut queued =
            crate::mcp_relay_receipt::tests::record("forward", "inline-approved", "allow");
        queued["remember"] = json!(true);
        queue.unwritten().requeue(vec![queued.clone()]);
        let mut forward = queued.clone();
        forward.as_object_mut().unwrap().remove("remember");
        let mut paged = queue
            .acknowledge_and_peek(None, None, DEFAULT_DRAIN_RECORDS)
            .records;
        let sequence = paged[0].seq;
        keep_handed_back(&queue, &mut paged, &[(sequence, forward.clone())]);
        assert_eq!(paged.len(), 1);
        assert_eq!(paged[0].record, forward);
        let again = queue
            .acknowledge_and_peek(None, None, DEFAULT_DRAIN_RECORDS)
            .records;
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].record, forward);

        let mut written = again;
        keep_handed_back(&queue, &mut written, &[]);
        assert!(written.is_empty());
        // The finished record left the queue, so no later page writes it.
        let after = queue
            .acknowledge_and_peek(None, None, DEFAULT_DRAIN_RECORDS)
            .records;
        assert!(after.is_empty());
    }

    /// One page holds two remembered records: the first is written in full,
    /// the second comes back stripped. The page fails on the second, and the
    /// retry sees only the second, without its flag.
    #[test]
    fn a_failed_page_retries_only_what_the_writer_handed_back() {
        let queue = DirectEvidenceQueue::default();
        let remembered = |tool: &str| {
            let mut record =
                crate::mcp_relay_receipt::tests::record("forward", "inline-approved", "allow");
            record["tool_name"] = json!(tool);
            record["params"]["name"] = json!(tool);
            record["remember"] = json!(true);
            record
        };
        let (first, second) = (remembered("first"), remembered("second"));
        queue
            .unwritten()
            .requeue(vec![first.clone(), second.clone()]);
        let mut stripped = second.clone();
        stripped.as_object_mut().unwrap().remove("remember");
        let mut paged = queue
            .acknowledge_and_peek(None, None, DEFAULT_DRAIN_RECORDS)
            .records;
        let sequence = paged[1].seq;
        keep_handed_back(&queue, &mut paged, &[(sequence, stripped.clone())]);
        assert_eq!(paged.len(), 1);
        assert!(has_unfinished_records(&paged, ""));
        let retried = queue
            .acknowledge_and_peek(None, None, DEFAULT_DRAIN_RECORDS)
            .records;
        assert_eq!(retried.len(), 1);
        assert_eq!(retried[0].record, stripped);
    }

    #[test]
    fn a_batch_acknowledges_the_queue_across_page_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_str().unwrap();
        let queue = DirectEvidenceQueue::default();
        for sequence in 0..=DEFAULT_DRAIN_RECORDS {
            assert!(queue.offer(json!({ "test_sequence": sequence })));
        }
        let bytes = commit_batch(false, Instant::now() + Duration::from_secs(2), || {
            commit_queued(home, &queue, None)
        })
        .and_then(|outcome| outcome.into_wire(&queue, None))
        .unwrap();
        let batch: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(batch["pages"], 2);
        assert_eq!(batch["record_count"], DEFAULT_DRAIN_RECORDS + 1);
        assert_eq!(batch["more"], false);
        assert_eq!(commit_queued(home, &queue, None).unwrap().record_count, 0);
    }

    /// A page the store took only part of still settles the queue: the
    /// written record leaves it before the partial write is reported, so the
    /// retry of the handed-back record cannot write the finished receipt a
    /// second time.
    #[test]
    fn a_partially_written_page_settles_the_queue_before_reporting_the_failure() {
        let queue = DirectEvidenceQueue::default();
        let relayed = |tool: &str| {
            let mut record =
                crate::mcp_relay_receipt::tests::record("block", "policy-block", "block");
            record["tool_name"] = json!(tool);
            record["params"]["name"] = json!(tool);
            record
        };
        assert!(queue.offer(relayed("written")));
        assert!(queue.offer(relayed("handed_back")));
        let mut paged = queue
            .acknowledge_and_peek_for_commit(DEFAULT_DRAIN_RECORDS)
            .records;
        assert_eq!(paged.len(), 2);
        let unwritten = vec![(paged[1].seq, paged[1].record.clone())];

        let error = write_plain(&queue, "", &mut paged, move |_, _| unwritten).unwrap_err();

        assert_eq!(error, "mcp_relay_receipt_unwritten:1");
        assert_eq!(paged.len(), 1);
        assert_eq!(paged[0].record["tool_name"], json!("handed_back"));
        assert_eq!(queue.pending_len(), 1);
        let retried = queue
            .acknowledge_and_peek_for_commit(DEFAULT_DRAIN_RECORDS)
            .records;
        assert_eq!(retried.len(), 1);
        assert_eq!(retried[0].record["tool_name"], json!("handed_back"));
    }

    /// A relayed record the resident composes no receipt from stays out of
    /// the native commit page. The page used to carry it and fail on it, and
    /// nothing took it off the queue, so every later commit failed the same
    /// way and the evidence behind it never drained.
    #[test]
    fn a_relay_record_without_a_receipt_keeps_the_native_commit_page_open() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_str().unwrap();
        let queue = DirectEvidenceQueue::default();
        let mut unwritable =
            crate::mcp_relay_receipt::tests::record("block", "policy-block", "block");
        // A block whose action names no block event: no receipt composes from
        // it now and none would compose from it later either.
        unwritable["policy_action"] = json!("allow");
        assert!(!mcp_relay_receipt::is_plain(&unwritable));
        assert!(queue.offer(unwritable));

        let page = commit_queued(home, &queue, None).unwrap();

        assert_eq!(page.record_count, 0);
        assert_eq!(page.remaining, 0);
        assert!(page.store_fatal.is_none());
        // The record keeps its place for the daemon's own writer instead of
        // blocking the resident's page.
        assert_eq!(queue.pending_len(), 1);
    }

    #[test]
    fn an_ordinary_record_behind_an_uncomposed_relay_record_still_commits() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_str().unwrap();
        let queue = DirectEvidenceQueue::default();
        let mut unwritable =
            crate::mcp_relay_receipt::tests::record("block", "policy-block", "block");
        unwritable["policy_action"] = json!("allow");
        assert!(queue.offer(unwritable));
        assert!(queue.offer(json!({"ordinary": true})));

        let page = commit_queued(home, &queue, None).unwrap();

        assert_eq!(page.record_count, 1);
        assert_eq!(queue.pending_len(), 1);
    }
}
