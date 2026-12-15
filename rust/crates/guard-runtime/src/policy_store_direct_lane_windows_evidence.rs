//! Bind Windows evidence work to the exact live ACK or its verified withdrawal.

use serde_json::Value;

use super::{
    Arc, DirectLaneAckV1, DirectLaneBinding, DirectLaneDefer, Instant, PolicySnapshotStore,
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
        let _publication = if after_withdrawal {
            Some(self.windows_ack_publication.try_lock().ok()?)
        } else {
            None
        };
        let binding = self.direct_lane.lock().ok()?.as_ref()?.clone();
        if binding.evidence_consumer.as_deref() != Some(publication) {
            return None;
        }
        if after_withdrawal {
            let mut state = binding.windows_evidence_ack.try_lock().ok()?;
            if *state == AckState::Published || !self.windows_ack_missing() {
                return None;
            }
            // A confirmed shutdown may reach an accepted publication whose
            // reply was lost before the publisher could write its ACK.
            *state = AckState::Withdrawn;
        } else {
            self.admit_binding_lease(&binding, Some(Instant::now()))
                .ok()?;
        }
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
        let _publication = self
            .windows_ack_publication
            .lock()
            .map_err(|_| STALE.to_owned())?;
        let binding = self
            .direct_lane
            .lock()
            .map_err(|_| STALE.to_owned())?
            .clone();
        let Some(binding) = binding.filter(|current| current.evidence_consumer.is_some()) else {
            if withdraw.is_none() {
                return mutate();
            }
            // A publication can lose its reply before it reaches this
            // resident. The candidate drain still checks the generation and
            // seals legacy producers before confirming shutdown.
            return if self.windows_ack_missing() {
                Ok(serde_json::json!({ "deleted": true }))
            } else {
                Err(STALE.to_owned())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_store::tests::{install_test_key, test_root};

    #[test]
    fn unaccepted_publication_can_withdraw_only_if_no_ack_exists() {
        let root = test_root("windows-absent-evidence-ack");
        install_test_key(&root, 9);
        let store = PolicySnapshotStore::new(&root, &"a".repeat(64)).unwrap();
        let publication = "b".repeat(32);
        let withdraw = || {
            store.mutate_windows_evidence_ack(None, false, Some(&publication), || {
                panic!("an unaccepted publication cannot delete an ACK")
            })
        };

        assert_eq!(withdraw().unwrap(), serde_json::json!({ "deleted": true }));
        let directory = root.join(super::super::DIRECT_LANE_ACK_DIRECTORY);
        std::fs::create_dir(&directory).unwrap();
        let ack = directory.join(super::super::DIRECT_LANE_ACK_FILE_NAME);
        std::fs::write(&ack, b"unverified ACK").unwrap();
        assert_eq!(withdraw().unwrap_err(), STALE);
        assert!(ack.exists());
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}
