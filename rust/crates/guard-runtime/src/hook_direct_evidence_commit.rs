//! Commit requests and publication-fenced legacy shutdown.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::batch_outcome::{commit_while, CommittedBatch};
use super::consumer::{AttemptError, ConsumerReply, NativeEvidenceConsumer};
use super::{
    acknowledge, commit_queued, note_counters, ConsumerPublication,
    HookDirectEvidenceCommitRequestV1, MAX_BATCH_MS,
};
use crate::hook_evidence_writer_op::{drained_writer_health, DrainedWriterHealth};
use crate::policy_store::policy_store_direct_lane::{DirectLaneBinding, DirectLaneDefer};
use crate::policy_store::PolicySnapshotStore;

pub(crate) fn commit_page(
    request: &HookDirectEvidenceCommitRequestV1,
    store: &PolicySnapshotStore,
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
        return CommittedBatch::default().into_wire_with_consumer(queue, None, None, Some(batch));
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
    let mut legacy_seal = None;
    let reply =
        NativeEvidenceConsumer::settle_unmanaged(batch.wait_for_quiescence, deadline, || {
            commit_unmanaged_page(request, store, deadline, &mut legacy_seal)
        })?;
    reply
        .outcome
        .into_wire_with_consumer(queue, reply.acknowledged.as_deref(), None, Some(batch))
}

fn commit_unmanaged_page(
    request: &HookDirectEvidenceCommitRequestV1,
    store: &PolicySnapshotStore,
    deadline: Instant,
    legacy_seal: &mut Option<Option<Arc<DirectLaneBinding>>>,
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
    // Acquire the seal once. A later retry may observe a replacement binding,
    // but the retiring publisher cannot seal that replacement's queue.
    if batch.consumer_candidates.is_some() && legacy_seal.is_none() {
        *legacy_seal = Some(
            store
                .seal_legacy_evidence_for_shutdown()
                .map_err(|error| AttemptError::Admission(error.code().to_owned()))?,
        );
    }
    let legacy_seal = legacy_seal.as_ref();
    if legacy_seal.is_some_and(|seal| !store.legacy_evidence_seal_holds(seal.as_ref())) {
        return Err(AttemptError::Admission(
            DirectLaneDefer::AckMismatch.code().to_owned(),
        ));
    }
    let recovered = legacy_seal.and_then(|seal| {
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
        if legacy_seal.is_some_and(|seal| !store.legacy_evidence_seal_holds(seal.as_ref())) {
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
    outcome.legacy_quiesced = legacy_seal.map(|seal| {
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
    // An unbound flush cannot seal a publication. It can still veto
    // shutdown when a producer holds a reservation outside the page.
    if batch.shutdown && legacy_seal.is_none() && queue.has_unsettled_work() {
        outcome.legacy_quiesced = Some(false);
    }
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
