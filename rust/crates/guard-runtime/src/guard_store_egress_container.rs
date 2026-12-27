//! The person's container engine (GSB-T223).
//!
//! Only a Unix socket at a known place in the home folder or the system's
//! run directory is lent: never the engine an environment variable or a
//! context file names, since the box can choose both, and never a TCP
//! engine, which the broker could not tell apart from any other host. A
//! socket that resolves inside the workspace lends nothing, as the box could
//! have put it there. The box's containers may mount the workspace alone.

use std::path::{Path, PathBuf};

use guard_egress_broker::container_lend::Engine;

/// Where engines put their socket under the home folder, in the order tried.
const HOME_SOCKETS: &[&str] = &[
    ".docker/run/docker.sock",
    ".orbstack/run/docker.sock",
    ".colima/default/docker.sock",
    ".rd/docker.sock",
];

/// The system-wide engine socket.
const SYSTEM_SOCKET: &str = "/var/run/docker.sock";

/// The engine the box may drive, when one is running on a socket the person
/// owns or the system provides.
pub(crate) fn lend(home: &Path, workspace: &Path) -> Option<Engine> {
    let candidates = HOME_SOCKETS
        .iter()
        .map(|relative| home.join(relative))
        .chain(std::iter::once(PathBuf::from(SYSTEM_SOCKET)));
    let socket = candidates
        .filter_map(|candidate| candidate.canonicalize().ok())
        .find(|socket| usable(socket, workspace))?;
    Engine::new(socket, &[workspace.to_path_buf()])
}

/// A Unix socket outside the workspace.
pub(crate) fn usable(socket: &Path, workspace: &Path) -> bool {
    let inside = workspace
        .canonicalize()
        .map_or(true, |workspace| socket.starts_with(workspace));
    !inside && is_socket(socket)
}

#[cfg(unix)]
fn is_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket())
}

#[cfg(not(unix))]
fn is_socket(_path: &Path) -> bool {
    false
}

#[cfg(all(test, unix))]
#[path = "guard_store_egress_container_tests.rs"]
mod tests;
