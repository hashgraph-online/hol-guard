//! Bubblewrap resolves a bind source by name when the box starts, so a path
//! swapped after it was checked would bring another object in. A mount cannot
//! change once made, so the box runs this runtime first: it compares each
//! granted path with what was checked, reports the answer to the sink on a
//! socket, and only then becomes the command.

use std::path::{Path, PathBuf};

use serde::Deserialize;

/// The runtime mode that does the comparison inside the box.
pub const PIN_CHECK_VERB: &str = "pin-check";
/// The folder in the box holding the two names below.
const FOLDER_IN_BOX: &str = "/run/guard-pins";
/// Where the box sees that runtime, bound read-only over an empty name.
const CHECK_IN_BOX: &str = "/run/guard-pins/check";
/// Where the box sees the sink's socket. The private folder's own path may be
/// too long for a socket address.
const SOCKET_IN_BOX: &str = "/run/guard-pins/sock";

/// One granted path and what stood there when the plan was checked: device,
/// inode, file type and, for a file, its link count (zero for a folder, which
/// gains names as ordinary work goes on).
#[derive(Deserialize)]
pub(super) struct Pin {
    path: PathBuf,
    identity: [u64; 4],
}

/// The runtime executable and the socket in the private directory on which
/// the sink hears the answer.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Check {
    runtime: PathBuf,
    socket: PathBuf,
}

/// The mounts the check needs and `command`, run only once every pin matches
/// what the box shows. `None` when there are pins and no sound way to check
/// them, or a pin cannot be written into the command line.
pub(super) fn guarded(
    pins: &[Pin],
    check: Option<&Check>,
    private_root: &Path,
    command: Vec<String>,
) -> Option<(Vec<String>, Vec<String>)> {
    if pins.is_empty() {
        return Some((Vec::new(), command));
    }
    let check = check?;
    let runtime = &check.runtime;
    if check.socket.parent() != Some(private_root)
        || !runtime.is_absolute()
        || !std::fs::symlink_metadata(runtime).is_ok_and(|meta| meta.file_type().is_file())
        || runtime.canonicalize().ok().as_deref() != Some(runtime.as_path())
    {
        return None;
    }
    // A folder of its own, made read-only, so the command cannot put another
    // file or socket under either name.
    let mounts = [
        "--tmpfs",
        FOLDER_IN_BOX,
        "--ro-bind",
        runtime.to_str()?,
        CHECK_IN_BOX,
        "--ro-bind",
        check.socket.to_str()?,
        SOCKET_IN_BOX,
        "--remount-ro",
        FOLDER_IN_BOX,
    ]
    .map(str::to_owned)
    .to_vec();
    let mut guarded = [CHECK_IN_BOX, PIN_CHECK_VERB, SOCKET_IN_BOX]
        .map(str::to_owned)
        .to_vec();
    for pin in pins {
        guarded.push(pin.path.to_str()?.to_owned());
        guarded.extend(pin.identity.map(|part| part.to_string()));
    }
    guarded.push("--".to_owned());
    guarded.extend(command);
    Some((mounts, guarded))
}

#[cfg(all(test, target_os = "linux"))]
#[path = "workspace_linux_pins_tests.rs"]
mod tests;
