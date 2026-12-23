use crate::hook_direct_evidence::DirectEvidenceQueue;
use crate::policy_store::PolicySnapshotStore;

/// How a withdrawn publication's shutdown drain hands off the queue.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) enum Handoff {
    /// A peer's live ACK attests the lane; that peer owns the queue.
    LivePeer,
    /// The peer the lane was handed to withdrew cleanly and left the queue settled.
    RetiredPeer,
}

#[cfg(unix)]
pub(super) fn handed_off(
    store: &PolicySnapshotStore,
    queue: &DirectEvidenceQueue,
    publication: &str,
) -> Option<Handoff> {
    if store.evidence_consumer_superseded(publication) {
        Some(Handoff::LivePeer)
    } else if !queue.has_unsettled_work() && store.evidence_consumer_peer_retired(publication) {
        Some(Handoff::RetiredPeer)
    } else {
        None
    }
}

/// Windows authorizes shutdown drains through its own ACK records
/// (`policy_store_direct_lane_windows_evidence.rs`).
#[cfg(not(unix))]
pub(super) fn handed_off(
    _store: &PolicySnapshotStore,
    _queue: &DirectEvidenceQueue,
    _publication: &str,
) -> Option<Handoff> {
    None
}
