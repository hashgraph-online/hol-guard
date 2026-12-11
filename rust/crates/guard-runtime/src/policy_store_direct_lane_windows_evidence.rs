//! Bind Windows evidence work to the exact live ACK or its verified withdrawal.

use serde_json::Value;

use super::{
    live_publisher_ack, Arc, DirectLaneAckV1, DirectLaneBinding, DirectLaneDefer, Instant,
    PolicySnapshotStore,
};

const STALE: &str = "direct_hook_evidence_consumer_stale";

#[derive(Default, PartialEq, Eq)]
pub(super) enum AckState {
    #[default]
    Pending,
    Published,
    Withdrawn,
}

pub(super) fn retain_ack_state(
    previous: Option<&Arc<DirectLaneBinding>>,
    mut next: Option<Arc<DirectLaneBinding>>,
) -> Option<Arc<DirectLaneBinding>> {
    if let Some((previous, current)) = previous.zip(next.as_mut().and_then(Arc::get_mut)) {
        if previous.evidence_consumer.is_some()
            && previous.evidence_consumer == current.evidence_consumer
        {
            current.windows_evidence_ack = Arc::clone(&previous.windows_evidence_ack);
        }
    }
    next
}

impl PolicySnapshotStore {
    pub(crate) fn evidence_consumer_binding(
        &self,
        publication: &str,
        after_withdrawal: bool,
    ) -> Option<Arc<DirectLaneBinding>> {
        let binding = self.direct_lane.lock().ok()?.as_ref()?.clone();
        if binding.evidence_consumer.as_deref() != Some(publication) {
            return None;
        }
        let mut state = binding.windows_evidence_ack.try_lock().ok()?;
        if after_withdrawal {
            if *state == AckState::Published || !self.windows_ack_missing() {
                return None;
            }
            // A confirmed shutdown may reach an accepted publication whose
            // reply was lost before the publisher could write its ACK.
            *state = AckState::Withdrawn;
        } else {
            if *state != AckState::Published {
                return None;
            }
            self.admit_binding_lease(&binding, Some(Instant::now()))
                .ok()?;
            let ack = self.read_direct_lane_ack().ok()?;
            if !matches_binding(&ack, &binding)
                || !live_publisher_ack(&ack)
                || !ack.windows_owner_is_live()
            {
                return None;
            }
        }
        drop(state);
        self.direct_lane
            .lock()
            .ok()?
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &binding))
            .then_some(binding)
    }

    /// Serialize owner-private ACK mutations with the binding's retirement.
    /// Only an explicit, successful compare-delete can authorize the tail drain.
    pub(crate) fn mutate_windows_evidence_ack(
        &self,
        bytes: Option<&[u8]>,
        write: bool,
        withdraw: Option<&str>,
        mutate: impl FnOnce() -> Result<Value, String>,
    ) -> Result<Value, String> {
        let binding = self
            .direct_lane
            .lock()
            .map_err(|_| STALE.to_owned())?
            .clone();
        let Some(binding) = binding.filter(|current| current.evidence_consumer.is_some()) else {
            return if withdraw.is_some() {
                Err(STALE.to_owned())
            } else {
                mutate()
            };
        };
        let mut state = binding
            .windows_evidence_ack
            .lock()
            .map_err(|_| STALE.to_owned())?;
        if let Some(publication) = withdraw {
            if binding.evidence_consumer.as_deref() != Some(publication) {
                return Err(STALE.to_owned());
            }
            if *state != AckState::Published && self.windows_ack_missing() {
                *state = AckState::Withdrawn;
                return Ok(serde_json::json!({ "deleted": true }));
            }
        }
        if *state == AckState::Withdrawn {
            return Err(STALE.to_owned());
        }
        let ack: DirectLaneAckV1 = bytes
            .and_then(|bytes| serde_json::from_slice(bytes).ok())
            .ok_or_else(|| STALE.to_owned())?;
        if !matches_binding(&ack, &binding) {
            return if write || withdraw.is_some() {
                Err(STALE.to_owned())
            } else {
                // A new binding may replace an old one before the publisher
                // settles an uncertain write under that older publication.
                mutate()
            };
        }
        if !ack.windows_owner_is_live() {
            return Err(STALE.to_owned());
        }
        let result = mutate()?;
        if write && result.get("written").and_then(Value::as_bool) == Some(true) {
            *state = AckState::Published;
        } else if result.get("deleted").and_then(Value::as_bool) == Some(true) {
            *state = if withdraw.is_some() {
                AckState::Withdrawn
            } else {
                AckState::Pending
            };
        }
        Ok(result)
    }

    fn windows_ack_missing(&self) -> bool {
        matches!(
            self.read_direct_lane_ack(),
            Err(DirectLaneDefer::AckMissing)
        )
    }
}

fn matches_binding(ack: &DirectLaneAckV1, binding: &DirectLaneBinding) -> bool {
    ack.generation == binding.generation
        && ack.policy_digest == binding.policy_digest
        && ack.evidence_consumer == binding.evidence_consumer
}
