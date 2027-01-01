//! The session envelope inside the strict provider's VM (ADR 0033).
//!
//! The host's launcher runs this as VM root with `--in-vm`, naming the
//! session directory it shares. VM root makes the workspace share's mount
//! private, binds it to a lower path on the VM's disk and mounts the
//! overlay at the workspace's own path, with the upper and work directories
//! on the VM's disk. The Linux envelope then binds that mount instead of
//! building one and maps the box user to the host user's ids. The sync
//! writes passing changes back through the bound lower path; a held or
//! conflicting change stays on the VM's disk.
//!
//! The host hands over what the box may use in a launch file in the shared
//! session directory: the harness's environment, including the egress
//! variables, and the broker port when the host serves the broker socket
//! the VM manager forwards. Nothing from it widens what the box can reach.

use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use guard_command::restricted_pytest::STRICT_VM_MARKER;
use nix::mount::{mount, umount2, MntFlags, MsFlags};
use serde::Deserialize;
use serde_json::{json, Value};

use super::conformance;
use super::session::{drive, serve_hooks, Launch, SessionDir};
use super::signals::take_stop_signals;
use super::strict::{LAUNCH_FILE, RESULT_FILE, VM_BROKER_SOCKET};
use super::Options;
use crate::contained_workspace_sink::{
    journal, path_text, unavailable, Failure, Outcome, SANDBOX_UNAVAILABLE,
};

/// The VM disk directory that holds each session's layers.
const STATE: &str = "/var/lib/hol-guard/strict";
const MAX_LAUNCH_BYTES: u64 = 1 << 20;
/// The variables the box gets from the VM rather than from the host.
const VM_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LaunchFile {
    pub(super) environment: Vec<(String, String)>,
    #[serde(default)]
    pub(super) broker_port: Option<u16>,
    /// Host paths the conformance probe must not see.
    #[serde(default)]
    pub(super) hidden: Vec<PathBuf>,
}

fn read_launch(share: &Path) -> Outcome<LaunchFile> {
    let file = std::fs::File::open(share.join(LAUNCH_FILE)).map_err(|_| unavailable("launch"))?;
    let mut bytes = Vec::new();
    file.take(MAX_LAUNCH_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable("launch"))?;
    serde_json::from_slice(&bytes).map_err(|_| unavailable("launch"))
}

/// The overlay VM root mounted at the workspace path, unmounted with the
/// bound lower path when the session ends.
struct Mounted {
    workspace: PathBuf,
    lower: PathBuf,
}

impl Mounted {
    fn new(workspace: &Path, session: &Path) -> Outcome<Self> {
        let refused = |_| {
            Failure::new(
                SANDBOX_UNAVAILABLE,
                "The strict VM could not mount the workspace overlay; nothing was started.",
            )
        };
        // Only the VM manager's share: an overlay a crashed session left
        // there would otherwise become the lower layer.
        let share = nix::sys::statfs::statfs(workspace).map_err(refused)?;
        if share.filesystem_type() != nix::sys::statfs::FUSE_SUPER_MAGIC {
            return Err(unavailable("workspace_share"));
        }
        let lower = session.join("lower");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&lower)
            .map_err(|_| unavailable("session_directory"))?;
        let options = format!(
            "lowerdir={},upperdir={},workdir={}",
            path_text(&lower)?,
            path_text(&session.join("upper"))?,
            path_text(&session.join("work"))?,
        );
        let none = None::<&str>;
        mount(none, workspace, none, MsFlags::MS_PRIVATE, none).map_err(refused)?;
        mount(
            Some(workspace),
            lower.as_path(),
            none,
            MsFlags::MS_BIND,
            none,
        )
        .map_err(refused)?;
        // Only the bound lower path is undone on a failure: the workspace
        // path is still the share itself.
        if let Err(error) = mount(
            Some("overlay"),
            workspace,
            Some("overlay"),
            MsFlags::empty(),
            Some(options.as_str()),
        ) {
            let _ = umount2(lower.as_path(), MntFlags::MNT_DETACH);
            return Err(refused(error));
        }
        Ok(Self {
            workspace: workspace.to_path_buf(),
            lower,
        })
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = umount2(self.workspace.as_path(), MntFlags::MNT_DETACH);
        let _ = umount2(self.lower.as_path(), MntFlags::MNT_DETACH);
    }
}

/// Whether the VM is the strict provider's: its marker, written by the
/// provisioning as root, is in place.
fn strict_vm() -> bool {
    std::fs::symlink_metadata(STRICT_VM_MARKER).is_ok_and(|metadata| {
        metadata.file_type().is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
    })
}

pub(super) fn run(options: &Options) -> Outcome<i32> {
    let start = |_| Failure::new(SANDBOX_UNAVAILABLE, "The session envelope could not start.");
    let (Some(share), Some((uid, gid))) = (&options.in_vm, options.host_ids) else {
        return Err(unavailable("in_vm"));
    };
    if !nix::unistd::geteuid().is_root() || !strict_vm() {
        return Err(Failure::new(
            SANDBOX_UNAVAILABLE,
            "--in-vm runs only as root inside the strict provider's VM; nothing was started.",
        ));
    }
    let share = std::fs::canonicalize(share).map_err(start)?;
    let workspace = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .map_err(start)?;
    let launch_file = read_launch(&share)?;
    let stop = take_stop_signals()?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(STATE)
        .map_err(|_| unavailable("session_directory"))?;
    let mut session = SessionDir::create_in(Path::new(STATE))?;
    let mounted = Mounted::new(&workspace, &session.path)?;
    let (sender, events) = mpsc::channel();
    let hook = session.path.join("h");
    serve_hooks(&hook, sender)?;
    let mut request = json!({
        "backend_executable": "/usr/bin/bwrap",
        "workspace": path_text(&workspace)?,
        "upper": path_text(&session.path.join("upper"))?,
        "work": path_text(&session.path.join("work"))?,
        "exec_roots": [],
        "hook_socket": path_text(&hook)?,
        "premounted": {"uid": uid, "gid": gid},
        "command": options.command,
    });
    // The box's relay socket is served here, by VM root, and relayed to the
    // broker socket the VM manager forwards from the host.
    if let Some(port) = launch_file.broker_port {
        let socket = session
            .path
            .join(crate::contained_egress_forward::SOCKET_NAME);
        let forwarder = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(start)?;
        if crate::contained_egress_forward::serve_socket(&socket, PathBuf::from(VM_BROKER_SOCKET))
            .is_ok()
        {
            request["broker"] = json!({
                "port": port,
                "socket": path_text(&socket)?,
                "forwarder": path_text(&forwarder)?,
            });
            request["trust_dir"] = Value::String(path_text(&share.join("trust"))?);
        }
    }
    let broker = request.get("broker").is_some();
    let environment = launch_file
        .environment
        .into_iter()
        // Without the relay the proxy variables would name a port nothing
        // listens on; the box has no route either way.
        .filter(|(name, _)| broker || !name.to_ascii_lowercase().contains("proxy"))
        .filter(|(name, _)| name != "PATH" && name != "HOME")
        .chain([
            ("PATH".to_owned(), VM_PATH.to_owned()),
            ("HOME".to_owned(), "/tmp".to_owned()),
        ])
        .collect();
    // The undo records stay on the VM's disk, owned by VM root; the
    // shared directory belongs to the host user. They are read through the
    // bound lower path but name the workspace path, which is the share
    // itself again once the overlay is unmounted.
    let keeper = journal::Keeper::open(Path::new(STATE), &session.id)?.restoring_to(&workspace);
    let launch = Launch {
        workspace,
        sync_root: mounted.lower.clone(),
        request,
        environment,
        write_denials: Vec::new(),
        keeper,
        check: options.check.then(|| conformance::Check {
            provider: conformance::STRICT_VM,
            hidden: launch_file.hidden,
            target: conformance::Target::open(),
        }),
        result: Some(share.join(RESULT_FILE)),
    };
    let code = drive(launch, &mut session, &stop, &events);
    drop(mounted);
    // The VM stops with the session, so nothing could finish this later.
    crate::contained_background::remove_copies(Path::new(STATE));
    code
}
