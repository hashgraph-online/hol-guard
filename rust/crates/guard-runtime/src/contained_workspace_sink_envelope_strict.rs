//! The strict session envelope provider on macOS (ADR 0033).
//!
//! Guard keeps one Lima VM per workspace, under a Lima home of its own in
//! the Guard home. The VM shares exactly three host paths: the workspace at
//! its own path, the workspace's session directories, and the Linux Guard
//! runtime read-only. It forwards no port; the only route out of it is the
//! broker socket the VM manager forwards from the session directories. Its
//! provisioning installs bubblewrap and writes the marker the in-VM
//! envelope requires.
//!
//! The configuration is built here and recorded beside the instance. An
//! instance whose recorded configuration differs, or that has none, is
//! refused, so a VM changed outside Guard never runs a session. The VM is
//! stopped, not deleted, when the session ends.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::super::{path_text, unavailable, Failure, Outcome, SANDBOX_UNAVAILABLE};
use super::Options;

/// The launch file the host leaves in the session directory for the VM.
pub(super) const LAUNCH_FILE: &str = "launch.json";
/// Where the VM leaves the count of changes it did not apply.
pub(super) const RESULT_FILE: &str = "result.json";
/// The broker socket inside the VM, forwarded from the host.
pub(super) const VM_BROKER_SOCKET: &str = "/run/hol-guard/broker.sock";
/// Where the VM sees the Linux runtime.
const VM_RUNTIME: &str = "/opt/hol-guard/runtime";
const RUNTIME_NAME: &str = "hol-guard-runtime";
const LIMACTL: [&str; 2] = ["/opt/homebrew/bin/limactl", "/usr/local/bin/limactl"];
const IMAGES: [(&str, &str); 2] = [
    (
        "aarch64",
        "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-arm64.img",
    ),
    (
        "x86_64",
        "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img",
    ),
];
const PROVISION: &str = "#!/bin/sh
set -eu
command -v bwrap >/dev/null || { apt-get update -q && apt-get install -yq bubblewrap; }
install -d -m 0755 /etc/hol-guard /run/hol-guard
install -d -m 0700 /var/lib/hol-guard/strict
install -m 0644 /dev/null /etc/hol-guard/strict-vm
";
/// A Unix socket path is bounded by `sockaddr_un`.
pub(super) const MAX_SOCKET_PATH: usize = 103;

/// Where one workspace's strict VM and sessions live.
#[derive(Debug)]
pub(super) struct Plan {
    pub(super) workspace: PathBuf,
    pub(super) runtime: PathBuf,
    pub(super) lima_home: PathBuf,
    pub(super) name: String,
    /// The workspace's session directories, shared with the VM.
    pub(super) sessions: PathBuf,
}

fn refused(message: &'static str) -> Failure {
    Failure::new(SANDBOX_UNAVAILABLE, message)
}

/// The plan for `workspace`, or the reason the strict provider refuses it.
/// Every path is canonical.
pub(super) fn plan(
    options: &Options,
    workspace: &Path,
    home: &Path,
    guard_home: &Path,
) -> Outcome<Plan> {
    if !options.state_dirs.is_empty()
        || !options.config_files.is_empty()
        || !options.exec_roots.is_empty()
    {
        return Err(refused(
            "The strict VM shares only the workspace; it takes no --state, --config or \
             --exec-root. Nothing was started.",
        ));
    }
    // The VM sees the workspace whole, so it may hold neither the home nor
    // the Guard home, nor sit inside the Guard home.
    if home.starts_with(workspace)
        || guard_home.starts_with(workspace)
        || workspace.starts_with(guard_home)
    {
        return Err(refused(
            "The strict VM cannot share a workspace that holds the home directory or the Guard \
             home. Nothing was started.",
        ));
    }
    let runtime = options
        .linux_runtime
        .as_deref()
        .and_then(|runtime| std::fs::canonicalize(runtime).ok())
        .filter(|runtime| runtime_file(&runtime.join(RUNTIME_NAME)))
        // The VM sees the runtime directory whole too, so the same rule
        // holds for it.
        .filter(|runtime| {
            runtime.is_dir()
                && apart(runtime, workspace)
                && !home.starts_with(runtime)
                && apart(runtime, guard_home)
        })
        .ok_or_else(|| {
            refused(
                "--linux-runtime names no directory with a Linux hol-guard-runtime that only \
                 its owner can change. Nothing was started.",
            )
        })?;
    let digest = Sha256::digest(path_text(workspace)?.as_bytes());
    let name = format!("guard-{}", &hex::encode(digest)[..12]);
    let state = guard_home.join(crate::codex_hook_bridge_direct::STATE_DIRECTORY);
    let sessions = state.join("strict-sessions").join(&name);
    Ok(Plan {
        workspace: workspace.to_path_buf(),
        runtime,
        lima_home: state.join("strict-vm"),
        name,
        sessions,
    })
}

fn apart(path: &Path, other: &Path) -> bool {
    !path.starts_with(other) && !other.starts_with(path)
}

/// A runtime the VM may run as root: a regular file only its owner, the
/// user or root, can change, in a directory no one else can swap it out of.
/// Every directory above it counts, since one another account can write
/// could rename the whole chain below it.
fn runtime_file(path: &Path) -> bool {
    let owned = |metadata: &std::fs::Metadata| {
        metadata.uid() == 0 || metadata.uid() == nix::unistd::getuid().as_raw()
    };
    let file = std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.file_type().is_file() && metadata.mode() & 0o022 == 0 && owned(&metadata)
    });
    file && path.ancestors().skip(1).all(|directory| {
        std::fs::symlink_metadata(directory).is_ok_and(|metadata| {
            // A sticky directory others can write, such as the temporary
            // directory, still lets no one rename an entry they do not own.
            metadata.file_type().is_dir()
                && owned(&metadata)
                && (metadata.mode() & 0o022 == 0 || metadata.mode() & 0o1000 != 0)
        })
    })
}

/// A YAML scalar: JSON's quoted string is valid YAML.
fn quoted(path: &Path) -> Outcome<String> {
    serde_json::to_string(&path_text(path)?).map_err(|_| unavailable("strict_config"))
}

/// The VM's Lima configuration.
pub(super) fn config(plan: &Plan) -> Outcome<String> {
    let workspace = quoted(&plan.workspace)?;
    let sessions = quoted(&plan.sessions)?;
    let runtime = quoted(&plan.runtime)?;
    let host_socket = quoted(&plan.sessions.join("broker.sock"))?;
    let mut yaml = String::from("vmType: vz\nimages:\n");
    for (arch, location) in IMAGES {
        yaml.push_str(&format!("- location: \"{location}\"\n  arch: {arch}\n"));
    }
    yaml.push_str("mountType: virtiofs\nmountInotify: false\nmounts:\n");
    for (location, mount_point, writable) in [
        (&workspace, &workspace, true),
        (&sessions, &sessions, true),
        (&runtime, &format!("\"{VM_RUNTIME}\""), false),
    ] {
        yaml.push_str(&format!(
            "- location: {location}\n  mountPoint: {mount_point}\n  writable: {writable}\n"
        ));
    }
    yaml.push_str(
        "containerd:\n  system: false\n  user: false\n\
         ssh:\n  loadDotSSHPubKeys: false\n  forwardAgent: false\n  forwardX11: false\n\
         propagateProxyEnv: false\nupgradePackages: false\n",
    );
    yaml.push_str(&format!(
        "portForwards:\n- guestSocket: \"{VM_BROKER_SOCKET}\"\n  hostSocket: {host_socket}\n  \
         reverse: true\n"
    ));
    for address in ["0.0.0.0", "127.0.0.1"] {
        yaml.push_str(&format!(
            "- guestIP: \"{address}\"\n  guestPortRange: [1, 65535]\n  ignore: true\n"
        ));
    }
    yaml.push_str("provision:\n- mode: system\n  script: |\n");
    for line in PROVISION.lines() {
        yaml.push_str(&format!("    {line}\n"));
    }
    Ok(yaml)
}

/// Whether the instance may run: it exists with the configuration Guard
/// recorded for it, both in Guard's record and in the instance's own
/// `lima.yaml` the VM manager starts it from (`Some(true)`), or neither
/// exists (`Some(false)`). Anything else, `None`, is refused.
pub(super) fn instance_state(plan: &Plan, config: &str) -> Option<bool> {
    let instance = plan.lima_home.join(&plan.name);
    let recorded = std::fs::read(record_path(plan)).ok();
    match (instance.exists(), recorded) {
        (true, Some(recorded)) => (recorded == config.as_bytes()
            && std::fs::read(instance.join("lima.yaml"))
                .is_ok_and(|live| live == config.as_bytes()))
        .then_some(true),
        (false, _) => Some(false),
        (true, None) => None,
    }
}

fn record_path(plan: &Plan) -> PathBuf {
    plan.lima_home.join(format!("{}.guard.yaml", plan.name))
}

fn private_dir(path: &Path) -> Outcome<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|_| unavailable("session_directory"))
}

fn private_file(path: &Path, bytes: &[u8]) -> Outcome<()> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|_| unavailable("session_directory"))
}

#[cfg(target_os = "macos")]
#[path = "contained_workspace_sink_envelope_strict_run.rs"]
mod host;
#[cfg(target_os = "macos")]
pub(super) use host::run;

#[cfg(test)]
#[path = "contained_workspace_sink_envelope_strict_tests.rs"]
mod tests;
