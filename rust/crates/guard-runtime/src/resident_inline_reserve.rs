//! How far an authentication worker may take on evaluation when the
//! evaluation queue is full, so a health check or a stop always finds a free
//! worker even when a review that never returns holds every one that took an
//! evaluation.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::resident_health_counters::{self as counters, QueueLane};

/// Authentication workers evaluating a request themselves because the
/// evaluation queue was full.
static INLINE_EVALUATIONS: AtomicUsize = AtomicUsize::new(0);

/// One inline evaluation, released when dropped.
pub(super) struct InlineEvaluation(());

impl Drop for InlineEvaluation {
    fn drop(&mut self) {
        INLINE_EVALUATIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Authentication workers spawned beyond [`crate::auth_workers`]. The inline
/// fallback never takes more than `auth_workers()` of them at once, so this
/// many always stay free to accept a health check or a stop, even when a
/// review that never returns holds every worker that took one. Burst capacity
/// is unchanged: as many workers may evaluate inline as before the reserve.
pub(super) const RESERVED_AUTH_WORKERS: usize = 1;

/// Take an inline evaluation for this authentication worker unless the
/// workers outside the reserve are all already evaluating.
pub(super) fn reserve_inline_evaluation() -> Option<InlineEvaluation> {
    let limit = crate::auth_workers();
    INLINE_EVALUATIONS
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |running| {
            may_inline(running, limit).then_some(running + 1)
        })
        .ok()
        .map(|_| InlineEvaluation(()))
}

pub(super) fn may_inline(running: usize, limit: usize) -> bool {
    running < limit
}

/// How long an authentication worker waits for evaluation queue space once
/// the inline limit is reached. Before the reserve, such a request sat in the
/// authentication queue until a worker freed up; answering it with overload at
/// once would turn a burst into client retries and back-off. The bound keeps a
/// reserved worker free well inside the health check's deadline.
pub(super) const FULL_QUEUE_WAIT: Duration = Duration::from_millis(500);
pub(super) const FULL_QUEUE_POLL: Duration = Duration::from_millis(1);

/// An evaluation held this long is waiting on something that may not answer,
/// so a full queue is not a burst that is about to drain.
const HELD_EVALUATION: Duration = Duration::from_secs(5);

/// Keep waiting for queue space only during an ordinary burst: within the
/// bound and while no evaluation looks held. A held evaluation means the queue
/// may never drain, and a waiting reserved worker could not answer health.
pub(super) fn should_wait_for_queue(
    now: Instant,
    wait_until: Instant,
    evaluation_held: bool,
) -> bool {
    !evaluation_held && now < wait_until
}

pub(super) fn evaluation_held() -> bool {
    counters::busy_workers(QueueLane::Evaluation, HELD_EVALUATION).1 > 0
}
