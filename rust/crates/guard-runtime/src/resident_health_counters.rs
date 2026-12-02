//! Bounded aggregate counters for the serving resident.
//!
//! A resident that is up but slow, that is refusing frames it cannot read, or
//! that is being handed requests it cannot authenticate, looks exactly like a
//! healthy one to a caller that can only see whether a reply came back. These
//! counters are what the difference looks like from inside the process: how
//! much work was served, how long it took, how big it was, and how it failed.
//!
//! Every figure here is a fixed counter in a fixed table. Nothing is keyed by
//! an operation, a command, a path or a caller, so the table cannot grow with
//! the work the resident does and cannot describe it either. A diagnostic that
//! is not allowed to read requests may read all of this.
//!
//! Totals saturate rather than wrap, and the two queue gauges are the only
//! figures that fall: everything else only rises for the life of the process.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use guard_contracts::ResidentCountersV1;

static SERVED_REQUESTS: AtomicU64 = AtomicU64::new(0);
static SERVICE_MICROS_TOTAL: AtomicU64 = AtomicU64::new(0);
static SERVICE_MICROS_MAX: AtomicU64 = AtomicU64::new(0);
static REQUEST_BYTES_TOTAL: AtomicU64 = AtomicU64::new(0);
static REQUEST_BYTES_MAX: AtomicU64 = AtomicU64::new(0);
static AUTH_FAILURES: AtomicU64 = AtomicU64::new(0);
static FRAME_ERRORS: AtomicU64 = AtomicU64::new(0);
static DEADLINE_EXCEEDED: AtomicU64 = AtomicU64::new(0);
static DIGEST_MISMATCHES: AtomicU64 = AtomicU64::new(0);
static PANICS: AtomicU64 = AtomicU64::new(0);

static EVALUATION_QUEUED: AtomicU64 = AtomicU64::new(0);
static EVALUATION_QUEUED_MAX: AtomicU64 = AtomicU64::new(0);
static CONTROL_QUEUED: AtomicU64 = AtomicU64::new(0);
static CONTROL_QUEUED_MAX: AtomicU64 = AtomicU64::new(0);

/// One slot per worker that can be serving a request at once. Each lane has
/// at most 32 workers, so a lane never runs out of slots; a worker that did
/// would go uncounted rather than wait.
const BUSY_SLOTS: usize = 64;

/// How long a worker may hold one request before it counts as stuck. Hook
/// reviews answer within seconds and their callers give up long before this,
/// so a worker still busy after it is waiting on something that will not
/// answer, such as a blocking read, and will not come back on its own. The
/// limit sits well above the longest legitimate hold: an MCP stdio session
/// receive or send long-polls for up to 120 seconds and may first wait on the
/// session lock, and repair must never stop a resident for serving one.
pub(crate) const STUCK_AFTER: Duration = Duration::from_secs(300);

/// The stuck limit health reports against. Debug builds read
/// `HOL_GUARD_TEST_STUCK_AFTER_MS` so the end-to-end recovery test can see a
/// stuck worker in seconds; release builds always use [`STUCK_AFTER`].
pub(crate) fn stuck_after() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = test_millis("HOL_GUARD_TEST_STUCK_AFTER_MS") {
        return Duration::from_millis(ms);
    }
    STUCK_AFTER
}

/// Debug builds only: while the file named by
/// `HOL_GUARD_TEST_HOLD_EVALUATION_FILE` exists, an evaluation worker that
/// takes a request holds it, standing in for a review that never returns. The
/// end-to-end recovery test uses it to drive a real stuck resident through
/// `resident-recover`. Compiled out of release builds.
pub(crate) fn hold_for_test() {
    #[cfg(debug_assertions)]
    if let Some(marker) = std::env::var_os("HOL_GUARD_TEST_HOLD_EVALUATION_FILE") {
        let until = Instant::now() + Duration::from_secs(600);
        while Instant::now() < until && std::path::Path::new(&marker).exists() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(debug_assertions)]
fn test_millis(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

/// When each busy worker took its request, in milliseconds after
/// [`busy_origin`] plus one, so zero can mean idle.
static EVALUATION_BUSY: [AtomicU64; BUSY_SLOTS] = [const { AtomicU64::new(0) }; BUSY_SLOTS];
static CONTROL_BUSY: [AtomicU64; BUSY_SLOTS] = [const { AtomicU64::new(0) }; BUSY_SLOTS];

fn busy_origin() -> Instant {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    *ORIGIN.get_or_init(Instant::now)
}

fn busy_stamp() -> u64 {
    u64::try_from(busy_origin().elapsed().as_millis())
        .unwrap_or(u64::MAX - 1)
        .saturating_add(1)
}

/// Which dispatch queue a request is sitting in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QueueLane {
    Evaluation,
    Control,
}

impl QueueLane {
    fn gauges(self) -> (&'static AtomicU64, &'static AtomicU64) {
        match self {
            Self::Evaluation => (&EVALUATION_QUEUED, &EVALUATION_QUEUED_MAX),
            Self::Control => (&CONTROL_QUEUED, &CONTROL_QUEUED_MAX),
        }
    }

    fn busy_slots(self) -> &'static [AtomicU64; BUSY_SLOTS] {
        match self {
            Self::Evaluation => &EVALUATION_BUSY,
            Self::Control => &CONTROL_BUSY,
        }
    }
}

/// A worker's claim on one busy slot, released when the request is done.
pub(crate) struct Busy(Option<&'static AtomicU64>);

impl Drop for Busy {
    fn drop(&mut self) {
        if let Some(slot) = self.0 {
            slot.store(0, Ordering::Release);
        }
    }
}

/// Mark one worker in `lane` busy until the returned claim is dropped.
pub(crate) fn enter_busy(lane: QueueLane) -> Busy {
    let stamp = busy_stamp();
    Busy(lane.busy_slots().iter().find(|slot| {
        slot.compare_exchange(0, stamp, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }))
}

/// Whether a slot stamped at `since` has been held for longer than `limit`
/// milliseconds at `now`. An idle slot (stamp zero) never is.
fn held_too_long(since: u64, now: u64, limit: u64) -> bool {
    since != 0 && now.saturating_sub(since) > limit
}

/// How many workers in `lane` are busy, and how many of those have held their
/// request for longer than `stuck_after`.
pub(crate) fn busy_workers(lane: QueueLane, stuck_after: Duration) -> (u32, u32) {
    let now = busy_stamp();
    let limit = u64::try_from(stuck_after.as_millis()).unwrap_or(u64::MAX);
    let (mut busy, mut stuck) = (0u32, 0u32);
    for slot in lane.busy_slots() {
        let since = slot.load(Ordering::Acquire);
        if since == 0 {
            continue;
        }
        busy = busy.saturating_add(1);
        if held_too_long(since, now, limit) {
            stuck = stuck.saturating_add(1);
        }
    }
    (busy, stuck)
}

/// Add to a running total without wrapping. A total that wrapped would read as
/// a resident that had suddenly done less work than it had an hour ago.
pub(crate) fn add(counter: &AtomicU64, value: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(value))
    });
}

/// Count one request that was answered, however it was answered, and charge
/// its service time and payload size to the aggregates.
///
/// `accepted_at` is when the resident took the request's header, so the span
/// covers the queue wait as well as the evaluation: a caller waiting on a
/// loaded resident is waiting for all of it.
pub(crate) fn record_served(accepted_at: Instant, request_bytes: usize) {
    add(&SERVED_REQUESTS, 1);
    let micros = u64::try_from(accepted_at.elapsed().as_micros()).unwrap_or(u64::MAX);
    add(&SERVICE_MICROS_TOTAL, micros);
    SERVICE_MICROS_MAX.fetch_max(micros, Ordering::Relaxed);
    let bytes = u64::try_from(request_bytes).unwrap_or(u64::MAX);
    add(&REQUEST_BYTES_TOTAL, bytes);
    REQUEST_BYTES_MAX.fetch_max(bytes, Ordering::Relaxed);
}

/// Count one connection that never got past the shared-secret handshake.
pub(crate) fn record_auth_failure() {
    add(&AUTH_FAILURES, 1);
}

/// Count one frame whose header, payload or reply could not be moved.
pub(crate) fn record_frame_error() {
    add(&FRAME_ERRORS, 1);
}

/// Count one request whose total budget ran out before a worker reached it.
pub(crate) fn record_deadline_exceeded() {
    add(&DEADLINE_EXCEEDED, 1);
}

/// Count one payload that did not match the digest in its own header.
pub(crate) fn record_digest_mismatch() {
    add(&DIGEST_MISMATCHES, 1);
}

/// Count one evaluation that panicked and was answered rather than lost.
pub(crate) fn record_panic() {
    add(&PANICS, 1);
}

/// Serializes the tests that read a lane gauge across a change of their own.
///
/// The gauges are process-wide and `cargo test` runs tests on parallel
/// threads, so a test asserting an exact depth has to be the only one moving
/// one. A poisoned lock is still a usable lock here: the gauges carry no
/// invariant a panicking test could break.
#[cfg(test)]
pub(crate) static GAUGE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Add one to a queue's depth and raise its peak to match.
fn claim(queued: &AtomicU64, peak: &AtomicU64) {
    let depth = queued.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    peak.fetch_max(depth, Ordering::Relaxed);
}

/// Take one off a queue's depth. A gauge already at zero stays there: a depth
/// that wrapped below zero would read as a queue holding more than the process
/// could ever have admitted.
fn release(queued: &AtomicU64) {
    let _ = queued.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_sub(1))
    });
}

/// Charge one request to a lane's queue and raise that lane's peak.
pub(crate) fn enter_queue(lane: QueueLane) {
    let (queued, peak) = lane.gauges();
    claim(queued, peak);
}

/// Release one request from a lane's queue once a worker has taken it.
pub(crate) fn leave_queue(lane: QueueLane) {
    release(lane.gauges().0);
}

/// This lane's queue depth now, and the deepest it has been.
pub(crate) fn lane_depth(lane: QueueLane) -> (u32, u32) {
    let (queued, peak) = lane.gauges();
    (
        u32::try_from(queued.load(Ordering::Relaxed)).unwrap_or(u32::MAX),
        u32::try_from(peak.load(Ordering::Relaxed)).unwrap_or(u32::MAX),
    )
}

/// Read every counter for one reply. The reads are independent, so a reply
/// built while the resident is working can hold figures from either side of a
/// single request. They are rates and sizes, not a ledger that has to balance.
pub(crate) fn snapshot() -> ResidentCountersV1 {
    ResidentCountersV1 {
        served_requests: SERVED_REQUESTS.load(Ordering::Relaxed),
        service_micros_total: SERVICE_MICROS_TOTAL.load(Ordering::Relaxed),
        service_micros_max: SERVICE_MICROS_MAX.load(Ordering::Relaxed),
        request_bytes_total: REQUEST_BYTES_TOTAL.load(Ordering::Relaxed),
        request_bytes_max: REQUEST_BYTES_MAX.load(Ordering::Relaxed),
        auth_failures: AUTH_FAILURES.load(Ordering::Relaxed),
        frame_errors: FRAME_ERRORS.load(Ordering::Relaxed),
        deadline_exceeded: DEADLINE_EXCEEDED.load(Ordering::Relaxed),
        digest_mismatches: DIGEST_MISMATCHES.load(Ordering::Relaxed),
        panics: PANICS.load(Ordering::Relaxed),
    }
}

#[cfg(test)]
#[path = "resident_health_counters_tests.rs"]
mod tests;
