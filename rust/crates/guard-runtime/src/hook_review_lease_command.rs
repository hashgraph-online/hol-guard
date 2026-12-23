#[cfg(unix)]
use std::fs::File;
use std::io::{BufRead, Read, Write};
use std::path::Path;

use serde::Deserialize;

use super::review_lease;

/// Hold the same shared lease for a library using an earlier resident.
/// Closing the input pipe releases the lock even when its caller exits early.
pub(crate) fn run_review_lease(
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<(), String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        guard_home: String,
        wait_ms: u64,
    }

    const INVALID: &str = "native_hook_review_lease_request_invalid";
    const LIMIT: u64 = 32 * 1024;
    let mut frame = Vec::new();
    (&mut input)
        .take(LIMIT + 1)
        .read_until(b'\n', &mut frame)
        .map_err(|_| INVALID.to_owned())?;
    if frame.len() as u64 > LIMIT || frame.last() != Some(&b'\n') {
        return Err(INVALID.to_owned());
    }
    let request: Request = serde_json::from_slice(&frame).map_err(|_| INVALID.to_owned())?;
    let guard_home = Path::new(&request.guard_home);
    if !guard_home.is_absolute() {
        return Err(INVALID.to_owned());
    }
    #[cfg(windows)]
    let _directory =
        crate::resident_state::bind_windows_existing_directory(guard_home, guard_home)?;
    let Some(lease) = review_lease(&request.guard_home, request.wait_ms)? else {
        return Ok(());
    };
    #[cfg(unix)]
    verify_review_lease(guard_home, &lease)?;
    output
        .write_all(b"held\n")
        .and_then(|()| output.flush())
        .map_err(|_| "native_hook_review_lease_answer_failed".to_owned())?;
    if input
        .read(&mut [0_u8; 1])
        .map_err(|_| "native_hook_review_lease_transport_lost".to_owned())?
        != 0
    {
        return Err(INVALID.to_owned());
    }
    #[cfg(unix)]
    verify_review_lease(guard_home, &lease)?;
    #[cfg(windows)]
    crate::resident_state::verify_windows_private_file(&lease)?;
    Ok(())
}

#[cfg(unix)]
fn verify_review_lease(guard_home: &Path, lease: &File) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    const INVALID: &str = "native_hook_review_lease_replaced";
    let held = lease.metadata().map_err(|_| INVALID.to_owned())?;
    let path = guard_home.join("extension-control-authority.lock");
    let reachable = std::fs::symlink_metadata(path).map_err(|_| INVALID.to_owned())?;
    if !reachable.is_file()
        || reachable.nlink() != 1
        || (reachable.dev(), reachable.ino()) != (held.dev(), held.ino())
    {
        return Err(INVALID.to_owned());
    }
    Ok(())
}
