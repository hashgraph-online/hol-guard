//! Hold an owner-private workspace readiness lease until the publisher closes its pipe.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path};

use guard_runtime_windows_process::{
    delete_private_file_handle, exact_handle_file_id, is_single_link_handle,
};

use crate::policy_store::policy_store_direct_lane::DIRECT_LANE_ACK_DIRECTORY;
use crate::resident_state::{ensure_private_directory_under, private_file};

pub(crate) const COMMAND: &str = "windows-hook-readiness-lease";
pub(crate) const FEATURE: &str = "native-windows-hook-readiness-lease-v1";
const UNAVAILABLE: &str = "windows_hook_readiness_lease_unavailable";

struct Lease(File);

impl Drop for Lease {
    fn drop(&mut self) {
        // Revocation is independent of deletion. Cleanup only touches the
        // handle opened at creation, even if the pathname now names a peer.
        let _ = fs2::FileExt::unlock(&self.0);
        let _ = delete_private_file_handle(&self.0);
    }
}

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
    let answer = serde_json::json!({"publication": publication, "file_id": file_id});
    writeln!(output, "{answer}").map_err(|_| UNAVAILABLE)?;
    output.flush().map_err(|_| UNAVAILABLE)?;

    // Closing the publisher's pipe releases a lease even if it exits
    // abruptly. Any input is also a request to close, never a second action.
    input.read(&mut [0; 1]).map_err(|_| UNAVAILABLE)?;
    Ok(())
}
