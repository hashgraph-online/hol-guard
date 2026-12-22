//! Bubblewrap resolves a bind source by name when the box starts, so a path
//! swapped after it was checked would bring another object in. A mount cannot
//! change once made, so the box compares each granted path with what was
//! checked before it runs anything, and runs nothing on a difference.

use std::path::PathBuf;

use serde::Deserialize;

/// One granted path and what stood there when the plan was checked: device,
/// inode, file type and, for a file, its link count.
#[derive(Deserialize)]
pub(super) struct Pin {
    path: PathBuf,
    identity: [u64; 4],
}

const CHECK: &str = "while [ \"$1\" != -- ]; do \
[ \"$(/usr/bin/stat -c \"$2\" -- \"$1\" 2>/dev/null)\" = \"$3\" ] || \
{ echo 'A file the sandbox was to read changed before it started.' >&2; exit 1; }; \
shift 3; done; shift; exec \"$@\"";

/// `command`, run only once every pin matches what the box shows.
pub(super) fn guarded(pins: &[Pin], command: Vec<String>) -> Vec<String> {
    if pins.is_empty() {
        return command;
    }
    let mut guarded = ["/bin/sh", "-c", CHECK, "sh"].map(str::to_owned).to_vec();
    for pin in pins {
        let [device, inode, _, names] = pin.identity;
        // A folder gains names as ordinary work goes on, so it pins none.
        let (format, seen) = match names {
            0 => ("%d:%i", format!("{device}:{inode}")),
            _ => ("%d:%i:%h", format!("{device}:{inode}:{names}")),
        };
        guarded.extend([
            pin.path.to_string_lossy().into_owned(),
            format.to_owned(),
            seen,
        ]);
    }
    guarded.push("--".to_owned());
    guarded.extend(command);
    guarded
}

#[cfg(all(test, target_os = "linux"))]
#[path = "workspace_linux_pins_tests.rs"]
mod tests;
