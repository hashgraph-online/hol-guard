//! Waiting for a direct lane the daemon closed to republish.
//!
//! The daemon closes the direct lane while it republishes a moved fact (saved
//! decisions, review facts, the structured view itself) and routes its hooks
//! through the edge meanwhile. The republish lands at a newer generation, so a
//! `PostToolUse` routed in that window names a generation the lane will not
//! come back at. Withholding at once hid ordinary output that happened to
//! finish during the republish, such as a contained run's.

use super::*;

/// How often a routed `PostToolUse` looks for the lane to reopen.
const REOPEN_POLL: Duration = Duration::from_millis(10);

/// How long after it opened a store is still taken for a resident the daemon
/// is publishing to for the first time.
const FIRST_BIND_WINDOW: Duration = Duration::from_secs(10);

/// A structured-output view and the acknowledged binding it was read under.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct StructuredLaneView {
    pub(crate) generation: u64,
    pub(crate) policy_digest: String,
    pub(crate) view: Option<Value>,
}

impl PolicySnapshotStore {
    /// The structured-output view for a hook the daemon routed here, waiting
    /// until `wait_until` for a lane the daemon closed to republish.
    ///
    /// The view comes from the requested generation and digest, or from a
    /// newer binding once its republish is acknowledged: that binding carries
    /// the daemon's current structured view, and the caller rechecks against
    /// the same binding before it releases content. Only a lane something
    /// marks as coming back is waited on (`direct_lane_reopens`); a lane that
    /// never opened has nothing that will reopen it, so it answers at once. A
    /// lane that is not back by `wait_until` answers `None`, which withholds.
    pub(crate) fn structured_output_binding_awaiting(
        &self,
        generation: u64,
        policy_digest: &str,
        wait_until: Instant,
    ) -> Option<StructuredLaneView> {
        let mut reopens = false;
        loop {
            let bound = self.bound_lane();
            let candidate = match &bound {
                Some((bound, digest)) if *bound == generation && digest == policy_digest => {
                    Some((generation, policy_digest))
                }
                Some((bound, digest)) if *bound > generation => Some((*bound, digest.as_str())),
                _ => None,
            };
            if let Some((generation, policy_digest)) = candidate {
                if let Some(view) =
                    self.structured_output_binding(generation, policy_digest, Some(wait_until))
                {
                    return Some(StructuredLaneView {
                        generation,
                        policy_digest: policy_digest.to_owned(),
                        view,
                    });
                }
            }
            // Kept once seen: the daemon removes the old ACK and binds the
            // lane before it acknowledges it, which would hide the mark again.
            reopens =
                reopens || self.direct_lane_reopens(generation, policy_digest, bound.as_ref());
            let now = Instant::now();
            if !reopens || now >= wait_until {
                return None;
            }
            std::thread::sleep(REOPEN_POLL.min(wait_until - now));
        }
    }

    /// Whether a lane that is closed now is one the daemon had open at
    /// `generation`, or is about to open.
    ///
    /// A lane that admitted a hook there was open. So was one whose ACK the
    /// daemon has not taken back: a resident that was stopped for a while
    /// finds that ACK expired, and one that replaced a killed resident finds
    /// it before any lane is bound. Without that ACK, a resident that has just
    /// started is being published to while no lane is bound, or while the
    /// bound one is newer than the generation the hook was routed under.
    fn direct_lane_reopens(
        &self,
        generation: u64,
        policy_digest: &str,
        bound: Option<&(u64, String)>,
    ) -> bool {
        if bound.is_some() && self.direct_lane_was_admitted_at(generation, policy_digest) {
            return true;
        }
        let publishing = bound.is_none_or(|(bound, _)| *bound > generation);
        (publishing && self.opened_at.elapsed() < FIRST_BIND_WINDOW)
            || self
                .read_direct_lane_ack()
                .is_ok_and(|ack| ack.generation == generation && ack.policy_digest == policy_digest)
    }

    /// Record that `binding` admitted a hook. Callers record only after
    /// every check that admission needs has passed, so a binding refused for
    /// a changed input never counts as the lane a routed hook waits on.
    ///
    /// The record is replaced under its lock and only while `binding` is
    /// still the bound lane: a publish that lands between a hook's checks and
    /// this write must not let the older binding overwrite the newer one's
    /// admission, which would end a routed hook's wait early.
    pub(super) fn note_direct_lane_admitted(&self, binding: &DirectLaneBinding) {
        let Ok(mut admitted) = self.direct_lane_admitted.lock() else {
            return;
        };
        let recorded = admitted.as_ref().is_some_and(|(generation, digest)| {
            *generation > binding.generation
                || (*generation == binding.generation && *digest == binding.policy_digest)
        });
        if recorded {
            return;
        }
        let bound = self.bound_lane().is_some_and(|(generation, digest)| {
            generation == binding.generation && digest == binding.policy_digest
        });
        if bound {
            *admitted = Some((binding.generation, binding.policy_digest.clone()));
        }
    }

    pub(super) fn forget_direct_lane_admission(&self) {
        if let Ok(mut admitted) = self.direct_lane_admitted.lock() {
            *admitted = None;
        }
    }

    fn direct_lane_was_admitted_at(&self, generation: u64, policy_digest: &str) -> bool {
        self.direct_lane_admitted.lock().is_ok_and(|admitted| {
            admitted.as_ref().is_some_and(|(admitted, digest)| {
                *admitted == generation && digest == policy_digest
            })
        })
    }

    fn bound_lane(&self) -> Option<(u64, String)> {
        self.direct_lane.lock().ok().and_then(|binding| {
            binding
                .as_ref()
                .map(|binding| (binding.generation, binding.policy_digest.clone()))
        })
    }
}

#[cfg(all(test, unix))]
#[path = "policy_store_direct_lane_reopen_tests.rs"]
mod tests;
