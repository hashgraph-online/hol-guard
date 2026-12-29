//! The acknowledged snapshot a posture commit is bound to.
//!
//! Every refusal here keeps the posture as it was. Each one has its own name,
//! because "the record moved on" and "the record could not be read" need
//! different repairs and the publisher logs only the name.
use std::path::Path;

use guard_policy_snapshot::PolicySnapshotV3;

use crate::policy_store::{authenticate_acked_record, read_acked_record, VERIFIER_KEY_BYTES};
use crate::resident_state::{lock_contention_deadline, pause_for_lock_contention};

pub(super) struct Expected<'a> {
    pub(super) guard_home: &'a Path,
    pub(super) state_base: &'a Path,
    pub(super) key: &'a [u8; VERIFIER_KEY_BYTES],
    pub(super) generation: u64,
    pub(super) policy_digest: &'a str,
    pub(super) scope_digest: &'a str,
}

impl Expected<'_> {
    /// The stored snapshot when it is exactly the acknowledged one. Only a
    /// record that cannot be read is tried again, and only briefly.
    pub(super) fn current(&self) -> Result<PolicySnapshotV3, String> {
        self.current_from(|| read_acked_record(self.guard_home, self.state_base))
    }

    pub(super) fn current_from(
        &self,
        read: impl Fn() -> Result<Option<(serde_json::Value, Vec<u8>)>, String>,
    ) -> Result<PolicySnapshotV3, String> {
        let deadline = lock_contention_deadline();
        let record = loop {
            match read() {
                Ok(record) => break record,
                Err(_) if pause_for_lock_contention(deadline) => {}
                Err(_) => return Err("native_policy_snapshot_posture_ack_unreadable".to_owned()),
            }
        };
        let (value, bytes) =
            record.ok_or_else(|| "native_policy_snapshot_posture_ack_missing".to_owned())?;
        let snapshot = authenticate_acked_record(value, &bytes, self.key)
            .ok_or_else(|| "native_policy_snapshot_posture_ack_unverified".to_owned())?;
        if snapshot.generation > self.generation {
            return Err("native_policy_snapshot_posture_ack_newer".to_owned());
        }
        if snapshot.generation < self.generation {
            return Err("native_policy_snapshot_posture_ack_older".to_owned());
        }
        if snapshot.policy_digest != self.policy_digest
            || snapshot.scope_contract.scope_digest != self.scope_digest
        {
            return Err("native_policy_snapshot_posture_ack_changed".to_owned());
        }
        Ok(snapshot)
    }
}
