//! What a workspace box may never reach of Guard itself: the loopback ports
//! its daemon answers on and its home directory (GSB-T121).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The profile lines for the loopback ports the command serves on or connects
/// to, less every port Guard's daemon may answer on: a box never reaches the
/// approval center or the control routes, whatever the command names (GSB-T121).
pub(super) fn port_rules(command: &[String], cwd: Option<&str>, home: Option<&str>) -> Vec<String> {
    let (mut ports, serves) = crate::pretool::launch_loopback_ports(command, cwd, home);
    ports.retain(|port| !crate::browser_guard_origin::daemon_port_possible(*port));
    if serves {
        super::loopback_rules(&ports)
    } else {
        super::connect_rules(&ports)
    }
}

/// The setting that keeps the servers `command` runs on this machine, when it
/// earns a port. The profile opens no port to a run started without
/// it.
#[must_use]
pub fn server_setting(
    command: &[String],
    cwd: Option<&str>,
    home: Option<&str>,
) -> Option<(&'static str, String)> {
    (!port_rules(command, cwd, home).is_empty())
        .then(|| ("NODE_OPTIONS", crate::pretool::node_options()))
}

/// Whether a run's `environment` holds that setting itself, and not a
/// `NODE_OPTIONS` that came from somewhere else.
#[must_use]
pub fn carries_server_setting(environment: &BTreeMap<String, String>) -> bool {
    environment.get("NODE_OPTIONS") == Some(&crate::pretool::node_options())
}

/// The Guard home as named and as resolved: Seatbelt matches the resolved
/// path, and a home that does not exist yet keeps the name it will have. A
/// home that holds one of the run's own `roots` is left to `(deny default)`,
/// which already closes everything in it outside those roots.
pub(super) fn guard_home_paths(roots: &[&Path]) -> Vec<PathBuf> {
    let Some(home) = crate::browser_guard_origin::current_guard_home() else {
        return Vec::new();
    };
    let mut paths = vec![home.clone()];
    if let Ok(resolved) = std::fs::canonicalize(&home) {
        if resolved != home {
            paths.push(resolved);
        }
    }
    if paths
        .iter()
        .any(|home| roots.iter().any(|root| root.starts_with(home)))
    {
        return Vec::new();
    }
    paths
}
