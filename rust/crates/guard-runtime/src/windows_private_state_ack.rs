//! Retire the Windows direct-lane ACK of a stopped publisher.

use crate::policy_store::policy_store_direct_lane::{
    windows_ack_owner, DIRECT_LANE_ACK_FILE_NAME, DIRECT_LANE_ACK_MAX_BYTES,
};

#[cfg(windows)]
use crate::policy_store::policy_store_direct_lane::DIRECT_LANE_ACK_DIRECTORY;

use super::PrivateStore;
#[cfg(windows)]
use super::SystemStore;

pub(super) fn prune_direct_lane_ack(
    store: &impl PrivateStore,
    directory: &str,
    private_root: &str,
    owner_is_gone: impl FnOnce(u32, &str) -> bool,
) -> Result<bool, String> {
    let Some(bytes) = store.read(
        directory,
        DIRECT_LANE_ACK_FILE_NAME,
        DIRECT_LANE_ACK_MAX_BYTES,
        None,
    )?
    else {
        return Ok(false);
    };
    let Some((pid, token)) = windows_ack_owner(&bytes) else {
        return Ok(false);
    };
    if !owner_is_gone(pid, &token) {
        return Ok(false);
    }
    // The retiring owner may renew its ACK while the stop waits for exit.
    // Re-read after exit and compare-delete only that owner's current bytes.
    let Some(bytes) = store.read(
        directory,
        DIRECT_LANE_ACK_FILE_NAME,
        DIRECT_LANE_ACK_MAX_BYTES,
        None,
    )?
    else {
        return Ok(false);
    };
    if windows_ack_owner(&bytes) != Some((pid, token)) {
        return Ok(false);
    }
    store.delete(
        directory,
        DIRECT_LANE_ACK_FILE_NAME,
        private_root,
        Some(&bytes),
    )
}

#[cfg(windows)]
pub(crate) fn windows_owner_is_gone(pid: u32, token: &str) -> bool {
    token
        .strip_prefix("windows:")
        .and_then(|creation_time| creation_time.parse::<u64>().ok())
        .is_some_and(|creation_time| {
            guard_runtime_windows_process::process_is_gone_or_replaced(pid, creation_time)
                .unwrap_or(false)
        })
}

#[cfg(windows)]
pub(super) fn wait_for_windows_owner_exit(pid: u32, token: &str) -> bool {
    wait_for_windows_owner_exit_within(pid, token, std::time::Duration::from_secs(8))
}

#[cfg(windows)]
fn wait_for_windows_owner_exit_within(pid: u32, token: &str, wait: std::time::Duration) -> bool {
    token
        .strip_prefix("windows:")
        .and_then(|creation_time| creation_time.parse::<u64>().ok())
        .is_some_and(|creation_time| {
            guard_runtime_windows_process::wait_for_process_exit_or_replacement(
                pid,
                creation_time,
                wait,
            )
            .unwrap_or(false)
        })
}

#[cfg(windows)]
pub(crate) fn prune_stopped_ack_for_home(home: &std::path::Path, time_left: std::time::Duration) {
    let directory = home.join("native-runtime").join(DIRECT_LANE_ACK_DIRECTORY);
    let (Some(directory), Some(home)) = (directory.to_str(), home.to_str()) else {
        return;
    };
    let wait = time_left.min(std::time::Duration::from_secs(8));
    let _ = prune_direct_lane_ack(&SystemStore, directory, home, |pid, token| {
        wait_for_windows_owner_exit_within(pid, token, wait)
    });
}

#[cfg(not(windows))]
pub(crate) fn windows_owner_is_gone(_pid: u32, _token: &str) -> bool {
    false
}

#[cfg(not(windows))]
pub(super) fn wait_for_windows_owner_exit(_pid: u32, _token: &str) -> bool {
    false
}
