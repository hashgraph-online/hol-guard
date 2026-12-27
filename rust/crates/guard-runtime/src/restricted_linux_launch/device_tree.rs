//! The run's own `/dev`: a fresh tmpfs with a fixed set of device nodes.
//!
//! bubblewrap's `--dev` is not used. It mounts `devpts`, which for an
//! unprivileged caller moves the run into a second user namespace nested
//! under the one that owns its mounts. `CAP_SYS_ADMIN` there has no say over
//! those mounts, so the launcher's `noexec` remounts all fail with `EPERM`
//! and no command starts. This route therefore gives no pseudo-terminal.
use super::plan::Result;
use nix::mount::{mount, MsFlags};
use std::os::unix::fs::MetadataExt;

/// The device nodes a run sees, bound from the host's own.
const DEVICES: [&str; 6] = [
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
];
/// The links programs expect in `/dev`, as link target and link.
const LINKS: [(&str, &str); 4] = [
    ("/proc/self/fd", "/dev/fd"),
    ("/proc/self/fd/0", "/dev/stdin"),
    ("/proc/self/fd/1", "/dev/stdout"),
    ("/proc/self/fd/2", "/dev/stderr"),
];
pub(super) const SHARED_MEMORY: &str = "/dev/shm";
/// The most the run can hold in shared memory.
const SHARED_MEMORY_OPTIONS: &str = "size=256m,mode=1777";
/// The bubblewrap words that build the tree.
pub(super) fn arguments() -> Vec<String> {
    let mut words = vec!["--tmpfs".to_owned(), "/dev".to_owned()];
    for node in DEVICES {
        words.extend(["--dev-bind", node, node].map(str::to_owned));
    }
    for (target, link) in LINKS {
        words.extend(["--symlink", target, link].map(str::to_owned));
    }
    words.extend(["--dir", SHARED_MEMORY].map(str::to_owned));
    words
}

/// Gives the run its own shared memory, then makes the rest of `/dev`
/// read-only, and answers the shared memory's identity for the Landlock
/// grant. The launcher does both so that every supported bubblewrap gets the
/// same result, and either one failing stops the launch.
pub(super) fn seal() -> Result<(u64, u64)> {
    const NO_SHARED_MEMORY: &str = "Linux private shared memory could not be mounted.";
    let none = None::<&str>;
    let kept = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    mount(
        Some("tmpfs"),
        SHARED_MEMORY,
        Some("tmpfs"),
        kept | MsFlags::MS_NOEXEC,
        Some(SHARED_MEMORY_OPTIONS),
    )
    .map_err(|_| NO_SHARED_MEMORY)?;
    let shared = std::fs::symlink_metadata(SHARED_MEMORY).map_err(|_| NO_SHARED_MEMORY)?;
    mount(
        none,
        "/dev",
        none,
        MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_RDONLY | kept,
        none,
    )
    .map_err(|_| "Linux device tree could not be made read-only.")?;
    Ok((shared.dev(), shared.ino()))
}
