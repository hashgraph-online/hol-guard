//! Hold an owner-private workspace readiness lease until the publisher closes its pipe.

#[cfg(windows)]
use std::fs::File;
#[cfg(windows)]
use std::io::{Read, Write};
#[cfg(windows)]
use std::path::{Component, Path};

#[cfg(windows)]
use guard_runtime_windows_process::{
    delete_private_file_handle, exact_handle_file_id, is_single_link_handle,
};

#[cfg(windows)]
use crate::policy_store::policy_store_direct_lane::DIRECT_LANE_ACK_DIRECTORY;
#[cfg(windows)]
use crate::resident_state::{ensure_private_directory_under, private_file};

pub(crate) const COMMAND: &str = "windows-hook-readiness-lease";
pub(crate) const FEATURE: &str = "native-windows-hook-readiness-lease-v1";
pub(crate) const HOME_FLAG: &str = "--guard-home";
const FRAME_LIMIT: usize = 256;

pub(crate) fn transport() -> serde_json::Value {
    let shape = serde_json::json!(guard_policy_snapshot::WindowsWorkspaceReadinessLease {
        publication: String::new(),
        file_id: String::new(),
    });
    let mut fields = shape.as_object().unwrap().keys().collect::<Vec<_>>();
    fields.sort_unstable();
    serde_json::json!({
        "feature": FEATURE,
        "argv": [COMMAND, HOME_FLAG],
        "startup_ms": 2000,
        "limit": FRAME_LIMIT,
        "fields": fields,
    })
}

#[cfg(windows)]
const UNAVAILABLE: &str = "windows_hook_readiness_lease_unavailable";

#[cfg(windows)]
struct Lease(File);

#[cfg(windows)]
impl Drop for Lease {
    fn drop(&mut self) {
        // Revocation is independent of deletion. Cleanup only touches the
        // handle opened at creation, even if the pathname now names a peer.
        let _ = fs2::FileExt::unlock(&self.0);
        let _ = delete_private_file_handle(&self.0);
    }
}

#[cfg(windows)]
pub(crate) fn run(home: &Path, mut input: impl Read, mut output: impl Write) -> Result<(), String> {
    if !home.is_absolute() || home.components().any(|part| part == Component::ParentDir) {
        return Err(UNAVAILABLE.into());
    }
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| UNAVAILABLE)?;
    let publication = hex::encode(nonce);
    let base = ensure_private_directory_under(&home.join("native-runtime"), home, true)?;
    let directory =
        ensure_private_directory_under(&base.join(DIRECT_LANE_ACK_DIRECTORY), home, true)?;
    let path = directory.join(format!(".workspace-readiness-{publication}.live"));
    let lease = Lease(private_file(&path, true, home)?);
    if !is_single_link_handle(&lease.0).map_err(|_| UNAVAILABLE)? {
        return Err(UNAVAILABLE.into());
    }
    let file_id = exact_handle_file_id(&lease.0)
        .map_err(|_| UNAVAILABLE)?
        .to_hex();
    fs2::FileExt::try_lock_exclusive(&lease.0).map_err(|_| UNAVAILABLE)?;
    let answer = guard_policy_snapshot::WindowsWorkspaceReadinessLease {
        publication,
        file_id,
    };
    let mut frame = serde_json::to_vec(&answer).map_err(|_| UNAVAILABLE)?;
    frame.push(b'\n');
    if frame.len() > FRAME_LIMIT {
        return Err(UNAVAILABLE.into());
    }
    output.write_all(&frame).map_err(|_| UNAVAILABLE)?;
    output.flush().map_err(|_| UNAVAILABLE)?;

    // Closing the publisher's pipe releases a lease even if it exits
    // abruptly. Any input is also a request to close, never a second action.
    input.read(&mut [0; 1]).map_err(|_| UNAVAILABLE)?;
    Ok(())
}
