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
    let owner = ack.windows_owner?;
    let creation = owner.start_token.strip_prefix("windows:")?;
    if ack.schema != DIRECT_LANE_ACK_SCHEMA
        || !ack.windows_publication.is_some_and(|publication| {
            publication.len() == 32 && publication.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        || owner.pid == 0
        || !creation.bytes().all(|byte| byte.is_ascii_digit())
        || creation.parse::<u64>().is_err()
    {
        return None;
    }
    Some((owner.pid, owner.start_token))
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
        serde_json::from_value(value).map_err(|_| DirectLaneDefer::AckMismatch)
    }
}
