//! Private ACK records for the direct resident hook lane.

use serde::Deserialize;

use super::{
    now_ms, read_private_json, validate_private_directory, DirectLaneDefer, PolicySnapshotStore,
};

/// Renewing an ACK must leave the state directory identity unchanged.
pub(crate) const DIRECT_LANE_ACK_DIRECTORY: &str = "direct-lane";
pub(crate) const DIRECT_LANE_ACK_FILE_NAME: &str = "ack.json";
pub(crate) const DIRECT_LANE_ACK_MAX_BYTES: u64 = 1024;
pub(super) const DIRECT_LANE_ACK_SCHEMA: &str = "guard-direct-lane-ack.v1";
/// A lease further ahead than this is not one the publisher would write.
pub(super) const DIRECT_LANE_ACK_MAX_LEASE_MS: u64 = 120_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DirectLaneAckV1 {
    pub(super) schema: String,
    pub(super) generation: u64,
    pub(super) policy_digest: String,
    pub(super) lease_expires_at_ms: u64,
    #[serde(default)]
    pub(super) evidence_consumer: Option<String>,
    #[serde(default)]
    windows_publication: Option<String>,
    #[serde(default)]
    windows_owner: Option<WindowsAckOwner>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WindowsAckOwner {
    pid: u32,
    start_token: String,
}

/// Extract the Windows process generation from an ACK with owner tracking.
pub(crate) fn windows_ack_owner(bytes: &[u8]) -> Option<(u32, String)> {
    let ack: DirectLaneAckV1 = serde_json::from_slice(bytes).ok()?;
    let (pid, token) = ack.windows_owner_identity()?;
    Some((pid, token.to_owned()))
}

impl DirectLaneAckV1 {
    #[cfg(windows)]
    pub(super) fn windows_owner_is_live(&self) -> bool {
        self.windows_owner_identity()
            .is_some_and(|(pid, expected)| {
                crate::codex_hook_identity::running_process_start_token(pid).as_deref()
                    == Some(expected)
            })
    }

    fn windows_owner_identity(&self) -> Option<(u32, &str)> {
        let owner = self.windows_owner.as_ref()?;
        let creation = owner.start_token.strip_prefix("windows:")?;
        if self.schema != DIRECT_LANE_ACK_SCHEMA
            || !self
                .windows_publication
                .as_ref()
                .is_some_and(|publication| {
                    publication.len() == 32
                        && publication.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            || owner.pid == 0
            || !creation.bytes().all(|byte| byte.is_ascii_digit())
            || (creation.len() > 1 && creation.starts_with('0'))
            || creation.parse::<u64>().is_err()
        {
            return None;
        }
        Some((owner.pid, &owner.start_token))
    }

    #[cfg(any(test, windows))]
    fn check_windows_owner(
        &self,
        owner_is_gone: impl FnOnce(u32, &str) -> bool,
    ) -> Result<(), DirectLaneDefer> {
        // An ACK created by an older publisher still has its bounded lease.
        if self.windows_owner.is_none() {
            return Ok(());
        }
        let (pid, token) = self
            .windows_owner_identity()
            .ok_or(DirectLaneDefer::AckMismatch)?;
        if owner_is_gone(pid, token) {
            return Err(DirectLaneDefer::AckExpired);
        }
        Ok(())
    }
}

/// Whether the publisher wrote this ACK and still renews it.
pub(super) fn live_publisher_ack(ack: &DirectLaneAckV1) -> bool {
    let Ok(now) = now_ms() else {
        return false;
    };
    ack.schema == DIRECT_LANE_ACK_SCHEMA
        && ack.lease_expires_at_ms > now
        && ack.lease_expires_at_ms <= now.saturating_add(DIRECT_LANE_ACK_MAX_LEASE_MS)
}

impl PolicySnapshotStore {
    pub(super) fn read_direct_lane_ack(&self) -> Result<DirectLaneAckV1, DirectLaneDefer> {
        let directory = self.state_base.join(DIRECT_LANE_ACK_DIRECTORY);
        match std::fs::symlink_metadata(&directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(DirectLaneDefer::AckMissing)
            }
            _ => {
                validate_private_directory(&directory).map_err(|_| DirectLaneDefer::AckMismatch)?
            }
        }
        let path = directory.join(DIRECT_LANE_ACK_FILE_NAME);
        let (value, _) = read_private_json(
            &path,
            DIRECT_LANE_ACK_MAX_BYTES,
            "direct_lane_ack",
            &self.state_base,
        )
        .map_err(|_| DirectLaneDefer::AckMismatch)?
        .ok_or(DirectLaneDefer::AckMissing)?;
        let ack: DirectLaneAckV1 =
            serde_json::from_value(value).map_err(|_| DirectLaneDefer::AckMismatch)?;
        #[cfg(windows)]
        if ack.evidence_consumer.is_some() {
            if !ack.windows_owner_is_live() {
                return Err(DirectLaneDefer::AckMismatch);
            }
        } else {
            ack.check_windows_owner(crate::windows_private_state::windows_owner_is_gone)?;
        }
        Ok(ack)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn windows_owner_rejection_uses_the_exact_process_generation() {
        let mut record = json!({
            "schema": DIRECT_LANE_ACK_SCHEMA,
            "generation": 1,
            "policy_digest": "a".repeat(64),
            "lease_expires_at_ms": now_ms().unwrap() + 1_000,
            "windows_publication": "b".repeat(32),
        });
        let legacy: DirectLaneAckV1 = serde_json::from_value(record.clone()).unwrap();
        assert!(legacy
            .check_windows_owner(|_, _| panic!("owner missing"))
            .is_ok());

        record["windows_owner"] = json!({"pid": 42, "startToken": "windows:101"});
        let current: DirectLaneAckV1 = serde_json::from_value(record.clone()).unwrap();
        assert!(current
            .check_windows_owner(|pid, token| {
                assert_eq!((pid, token), (42, "windows:101"));
                false
            })
            .is_ok());
        assert!(matches!(
            current.check_windows_owner(|_, _| true),
            Err(DirectLaneDefer::AckExpired)
        ));

        record["windows_owner"]["startToken"] = json!("windows:0101");
        let noncanonical: DirectLaneAckV1 = serde_json::from_value(record.clone()).unwrap();
        assert!(matches!(
            noncanonical.check_windows_owner(|_, _| panic!("owner proof invalid")),
            Err(DirectLaneDefer::AckMismatch)
        ));
        record["windows_owner"]["startToken"] = json!("windows:101");
        record["windows_publication"] = json!(null);
        let incomplete: DirectLaneAckV1 = serde_json::from_value(record).unwrap();
        assert!(matches!(
            incomplete.check_windows_owner(|_, _| panic!("owner proof invalid")),
            Err(DirectLaneDefer::AckMismatch)
        ));
    }
}
