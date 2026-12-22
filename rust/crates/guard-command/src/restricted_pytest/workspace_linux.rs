//! Linux backend for `workspace-contained-v1`.
//!
//! Landlock grants directories but cannot deny writes below a granted one, so
//! it cannot express the macOS profile's protected paths at any depth.
//! Bubblewrap instead runs the command in fresh user, mount, PID, network, IPC
//! and UTS namespaces, with the workspace as the lower layer of an overlay.
//! Every write lands in a private upper directory, which `workspace_overlay`
//! checks against the same denials before applying it to the workspace.
//! Credential files the workspace already holds are hidden for the run.

use super::credentials::patterns;
use super::*;
use serde::Deserialize;
use serde_json::{json, Value};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// System directories the command may read and execute from, as on macOS.
const SYSTEM_ROOTS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64"];
/// Configuration files ordinary tools read; no credential store is listed.
const SYSTEM_FILES: &[&str] = &[
    "/etc/alternatives",
    "/etc/group",
    "/etc/hosts",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/protocols",
    "/etc/services",
];
/// Where the launcher and the probe keep overlay directories. One fixed
/// place, so the probe proves the filesystem the launcher will use.
pub(crate) const OVERLAY_PARENT: &str = "/tmp";
/// Workspace entries walked to find credentials to hide.
const MAX_ENTRIES: usize = 500_000;
const MAX_MASKS: usize = 256;
const PROBE_SECONDS: u64 = 5;
/// The runtime mode that relays the box's loopback port to the broker.
pub const EGRESS_FORWARD_VERB: &str = "egress-forward";
/// Where the box sees that relay, bound read-only over an empty name.
pub const EGRESS_FORWARDER_IN_BOX: &str = "/run/guard-egress/forward";

/// The box's route to the egress broker (GSB-T066): the runtime executable
/// bound read-only into the box, the broker's port it listens on inside the
/// box, and the socket in the private directory it relays to.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Broker {
    port: u16,
    socket: PathBuf,
    forwarder: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    backend_executable: PathBuf,
    workspace: PathBuf,
    private_root: PathBuf,
    upper: PathBuf,
    work: PathBuf,
    exec_roots: Vec<PathBuf>,
    /// Scripts outside the workspace the command launches, each one file.
    #[serde(default)]
    read_files: Vec<PathBuf>,
    command: Vec<String>,
    /// A linked worktree's shared Git directory, with its overlay layers.
    #[serde(default)]
    linked_git: Option<super::workspace_linked::LinkedGit>,
    #[serde(default)]
    shared_upper: Option<PathBuf>,
    #[serde(default)]
    shared_work: Option<PathBuf>,
    /// The broker route, when the run has an egress session. Without it
    /// the box's network namespace holds only its own loopback.
    #[serde(default)]
    broker: Option<Broker>,
    /// Added to every request by the Python bridge; unused here.
    #[serde(default, rename = "search_path")]
    _search_path: String,
    /// The caller's home, which no derived root may be or sit above.
    #[serde(default)]
    home: Option<PathBuf>,
    /// The Guard home, which no derived root or prompted read may reach.
    #[serde(default)]
    guard_home: Option<PathBuf>,
    /// Paths the user's own prompts named this session, read-only.
    #[serde(default)]
    session_reads: Vec<PathBuf>,
    /// The folders of `session_reads` the user allowed: one that cannot be
    /// mounted fails the launch instead of being left out.
    #[serde(default)]
    approved_reads: Vec<PathBuf>,
    /// The temporary folder the command moves into, read-only.
    #[serde(default)]
    scratch_root: Option<PathBuf>,
    /// The directory this session's contained runs share as `$TMPDIR`.
    #[serde(default)]
    session_tmp: Option<PathBuf>,
    /// Contained entry is on: grant the declared sibling checkouts read-only.
    #[serde(default)]
    derive_roots: bool,
    /// What each granted path was, checked again inside the box before the
    /// command, so a path swapped after the plan runs nothing.
    #[serde(default)]
    pinned: Vec<pins::Pin>,
    /// How the box checks them; required when there are pins.
    #[serde(default)]
    pin_check: Option<pins::Check>,
}

/// Whether `root` is one of the folders the user allowed.
fn allowed(approved: &[PathBuf], root: &Path) -> bool {
    approved
        .iter()
        .any(|folder| folder == root || folder.canonicalize().is_ok_and(|folder| folder == root))
}

fn unavailable(message: &str) -> RestrictedPytestError {
    RestrictedPytestError::new(PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE, message)
}

fn invalid() -> RestrictedPytestError {
    RestrictedPytestError::new(
        PYTEST_INVALID_COMMAND_REASON_CODE,
        "Invalid workspace sandbox request.",
    )
}

/// Whether this host can run the workspace sandbox: a trusted bubblewrap that
/// can mount an overlay in an unprivileged user namespace, with whiteouts and
/// opaque directories recorded in the upper layer. Probed once per process.
pub(crate) fn available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| cfg!(target_os = "linux") && probe().is_some())
}

fn probe() -> Option<()> {
    let (_, bwrap) = select_backend("linux", None, "/usr/bin:/bin").ok()?;
    let root = Path::new(OVERLAY_PARENT).join(format!(
        "hol-guard-overlay-probe-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_nanos()
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&root).ok()?;
    let result = run_probe(&bwrap, &root);
    remove_overlay_root(&root);
    result
}

fn run_probe(bwrap: &Path, root: &Path) -> Option<()> {
    let (lower, upper, work) = (root.join("lower"), root.join("upper"), root.join("work"));
    for directory in [&lower, &upper, &work, &lower.join("d")] {
        std::fs::create_dir_all(directory).ok()?;
    }
    std::fs::write(lower.join("d/old"), b"").ok()?;
    std::fs::write(lower.join("gone"), b"").ok()?;
    let mut argv = base_argv(bwrap, &[]);
    let lower_text = lower.to_string_lossy().into_owned();
    argv.extend(overlay_argv(&lower_text, &upper, &work));
    argv.extend(
        [
            "--chdir",
            &lower_text,
            "--",
            "/bin/sh",
            "-c",
            "echo x > new && rm gone && rm -rf d && mkdir d",
        ]
        .map(str::to_owned),
    );
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(PROBE_SECONDS);
    let status = loop {
        if let Some(status) = child.try_wait().ok()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let changes = super::workspace_overlay::probe_changes(&upper)?;
    (status.success() && changes).then_some(())
}

/// The namespace, filesystem and device arguments every launch shares.
fn base_argv(bwrap: &Path, exec_roots: &[PathBuf]) -> Vec<String> {
    let mut argv = vec![bwrap.to_string_lossy().into_owned()];
    argv.extend(
        [
            "--die-with-parent",
            "--new-session",
            "--unshare-all",
            "--cap-drop",
            "ALL",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
        ]
        .map(str::to_owned),
    );
    for root in SYSTEM_ROOTS {
        let path = Path::new(root);
        match path.symlink_metadata() {
            // Merged-/usr systems link `/bin` to `usr/bin`; keep the link.
            Ok(metadata) if metadata.file_type().is_symlink() => {
                if let Ok(target) = std::fs::read_link(path) {
                    argv.extend([
                        "--symlink".to_owned(),
                        target.to_string_lossy().into_owned(),
                        (*root).to_owned(),
                    ]);
                }
            }
            Ok(_) => argv.extend([
                "--ro-bind".to_owned(),
                (*root).to_owned(),
                (*root).to_owned(),
            ]),
            Err(_) => {}
        }
    }
    for file in SYSTEM_FILES {
        argv.extend([
            "--ro-bind-try".to_owned(),
            (*file).to_owned(),
            (*file).to_owned(),
        ]);
    }
    for root in exec_roots {
        let root = root.to_string_lossy().into_owned();
        argv.extend(["--ro-bind-try".to_owned(), root.clone(), root]);
    }
    argv
}

fn overlay_argv(lower: &str, upper: &Path, work: &Path) -> Vec<String> {
    vec![
        "--overlay-src".to_owned(),
        lower.to_owned(),
        "--overlay".to_owned(),
        upper.to_string_lossy().into_owned(),
        work.to_string_lossy().into_owned(),
        lower.to_owned(),
    ]
}

#[path = "workspace_linux_hooks.rs"]
mod hooks;
#[path = "workspace_linux_masks.rs"]
mod masks;
#[path = "workspace_linux_pins.rs"]
mod pins;
use super::profiles::workspace_profile::links::linked_protected_aliases;
use masks::{credential_masks, credential_masks_listing, Unreadable};
pub use pins::PIN_CHECK_VERB;

/// Whether the launch can list and hide every credential path under `root`.
pub(super) fn masks_fit(root: &Path) -> bool {
    credential_masks(root, Unreadable::Refuse).is_some()
}

fn workspace_argv(input: &Input) -> Result<Vec<String>, RestrictedPytestError> {
    let paths = [
        &input.workspace,
        &input.private_root,
        &input.upper,
        &input.work,
    ];
    if paths.iter().any(|path| !path.is_absolute())
        || input.command.is_empty()
        || [&input.private_root, &input.upper, &input.work]
            .iter()
            .any(|path| path.starts_with(&input.workspace) || input.workspace.starts_with(path))
        || input.upper.starts_with(&input.private_root)
        || input.work.starts_with(&input.private_root)
    {
        return Err(invalid());
    }
    // A Guard home that is the workspace cannot be hidden from a command run
    // in it, and the sink's write denial is checked only after the run.
    if input
        .guard_home
        .as_deref()
        .and_then(|guard_home| {
            crate::contained_entry::guard_home_within(&input.workspace, guard_home)
        })
        .is_some_and(|guard_home| guard_home == input.workspace)
    {
        return Err(unavailable(
            "The Guard home is this workspace, so the workspace sandbox cannot hide it.",
        ));
    }
    let shared = shared_layers(input)?;
    let backend = trusted_backend_executable(&input.backend_executable)
        .ok_or_else(|| unavailable("The workspace sandbox backend is not trusted."))?;
    // A walk that cannot finish fails the same way whether the tree is too
    // large or a directory in it cannot be read, so the reason names both.
    let uninspected =
        || unavailable("The workspace sandbox could not inspect all of the workspace.");
    let exec_roots: Vec<PathBuf> = input
        .exec_roots
        .iter()
        .filter(|root| !root.starts_with(&input.workspace))
        .cloned()
        .collect();
    // A hard link names the same file as the credential it was made from, so
    // a mask over the credential's own name leaves the link readable. Every
    // other name is masked as well.
    let mut link_roots = vec![input.workspace.as_path()];
    link_roots.extend(shared.as_ref().map(|(linked, _, _)| linked.checkout()));
    let scratch = input.scratch_root.as_deref();
    if scratch.is_some_and(|root| {
        !crate::pretool::workspace_scratch_granted(
            root,
            &input.workspace,
            input.home.as_deref(),
            input.guard_home.as_deref(),
        )
    }) {
        return Err(invalid());
    }
    link_roots.extend(scratch);
    let aliases = linked_protected_aliases(&link_roots)?;
    let mut repositories = Vec::new();
    let mut masks =
        credential_masks_listing(&input.workspace, Unreadable::Refuse, &mut repositories)
            .ok_or_else(uninspected)?;
    masks.extend(aliases.into_iter().map(|alias| {
        let folder = alias.is_dir();
        (alias, folder)
    }));
    if let Some((linked, _, _)) = shared {
        masks.extend(
            credential_masks(linked.checkout(), Unreadable::Refuse).ok_or_else(uninspected)?,
        );
    }
    // An installed dependency tree is granted whole, because the links a tool
    // directory inside it holds point at the packages beside them. The rest
    // of the tree comes with it, so a credential file anywhere in it is
    // hidden exactly as one in the workspace is. A directory of the tree that
    // cannot be enumerated is hidden rather than refused, so an installed
    // package does not fail the run the grant exists to let through. The
    // other granted roots name a single tool or cache directory and carry no
    // tree to walk.
    for root in exec_roots
        .iter()
        .filter(|root| is_package_tree(root.as_path()) && root.is_dir())
    {
        masks.extend(credential_masks(root, Unreadable::Hide).ok_or_else(|| {
            unavailable("The workspace sandbox could not inspect all of a granted package tree.")
        })?);
    }
    // The sibling checkouts the workspace's manifests depend on by path are
    // bound read-only, with any credential file inside them hidden.
    let derived = if input.derive_roots {
        super::derived_roots::declared(
            &input.workspace,
            input.home.as_deref(),
            input.guard_home.as_deref(),
        )
    } else {
        Vec::new()
    };
    for root in &derived {
        masks.extend(credential_masks(root, Unreadable::Hide).ok_or_else(|| {
            unavailable("The workspace sandbox could not inspect all of a derived root.")
        })?);
    }
    if let Some(root) = scratch {
        masks.extend(credential_masks(root, Unreadable::Hide).ok_or_else(|| {
            unavailable("The workspace sandbox could not inspect all of a temporary folder.")
        })?);
    }
    // What the user's own prompts named this session, read-only, with any
    // credential file inside a named directory hidden. A prompt-named
    // directory too large to search is left out, so the run meets an
    // ordinary error there. A folder the user allowed is never left out
    // quietly: the allow stands, so every retry would meet the same missing
    // mount, and the launch fails with the reason instead.
    let mut prompted = Vec::new();
    for root in crate::contained_prompt_reads::rechecked(
        &input.session_reads,
        &input.workspace,
        input.home.as_deref(),
        input.guard_home.as_deref(),
    ) {
        if root.is_dir() {
            let Some(hidden) = credential_masks(&root, Unreadable::Hide) else {
                if allowed(&input.approved_reads, &root) {
                    return Err(unavailable(
                        "The workspace sandbox could not inspect all of a folder you allowed.",
                    ));
                }
                continue;
            };
            masks.extend(hidden);
        }
        prompted.push(root);
    }
    let (masks, documents) = masks::settle(masks, &input.workspace, input.guard_home.as_deref());
    let mut argv = base_argv(&backend, &exec_roots);
    for file in &input.read_files {
        let regular = std::fs::symlink_metadata(file).is_ok_and(|meta| meta.file_type().is_file());
        if !file.is_absolute()
            || file.starts_with(&input.workspace)
            || file.starts_with(&input.private_root)
            || !regular
            || file.canonicalize().ok().as_deref() != Some(file.as_path())
            || file.to_str().is_none_or(|text| {
                crate::secret_path_probe::is_request_secret_path(text, None, None)
            })
        {
            return Err(invalid());
        }
        let file = file.to_string_lossy().into_owned();
        argv.extend(["--ro-bind".to_owned(), file.clone(), file]);
    }
    for root in derived
        .iter()
        .map(PathBuf::as_path)
        .chain(scratch)
        .chain(prompted.iter().map(PathBuf::as_path))
    {
        let root = root.to_string_lossy().into_owned();
        argv.extend(["--ro-bind".to_owned(), root.clone(), root]);
    }
    let private = input.private_root.to_string_lossy().into_owned();
    argv.extend(["--bind".to_owned(), private.clone(), private]);
    if let Some(tmp) = &input.session_tmp {
        let tmp = crate::contained_session_tmp::checked(tmp).ok_or_else(invalid)?;
        let tmp = tmp.to_string_lossy().into_owned();
        argv.extend(["--bind".to_owned(), tmp.clone(), tmp]);
    }
    if let Some((linked, upper, work)) = shared {
        // The main checkout is readable; only its shared `.git` takes writes,
        // which the overlay check confines to objects, refs and the entry.
        let checkout = linked.checkout().to_string_lossy().into_owned();
        argv.extend(["--ro-bind".to_owned(), checkout.clone(), checkout]);
        argv.extend(overlay_argv(&linked.common.to_string_lossy(), upper, work));
    }
    let workspace = input.workspace.to_string_lossy().into_owned();
    argv.extend(overlay_argv(&workspace, &input.upper, &input.work));
    let masked: Vec<PathBuf> = masks.iter().map(|(path, _)| path.clone()).collect();
    argv.extend(masks::mount_argv(masks, documents));
    repositories.sort();
    argv.extend(hooks::hook_argv(
        &input.workspace,
        &repositories,
        &input.private_root,
        &masked,
    )?);
    if let Some(broker) = &input.broker {
        argv.extend(broker_argv(broker, &input.private_root)?);
    }
    let mut command = Vec::new();
    if let Some(broker) = &input.broker {
        command.extend([
            EGRESS_FORWARDER_IN_BOX.to_owned(),
            EGRESS_FORWARD_VERB.to_owned(),
            broker.port.to_string(),
            broker.socket.to_string_lossy().into_owned(),
            "--".to_owned(),
        ]);
    }
    command.extend(input.command.iter().cloned());
    let (check, command) = pins::guarded(
        &input.pinned,
        input.pin_check.as_ref(),
        &input.private_root,
        command,
    )
    .ok_or_else(invalid)?;
    argv.extend(check);
    argv.extend(["--chdir".to_owned(), workspace, "--".to_owned()]);
    argv.extend(command);
    if !holds_no_host_network(&argv) {
        return Err(invalid());
    }
    masks::fits(&argv)
        .then_some(argv)
        .ok_or_else(|| unavailable(masks::TOO_LONG))
}

/// The self-check before each run (GSB-T066): the box gets its own network
/// namespace, whose only route out is the broker relay, and nothing before
/// the command joins it back to the host's.
pub(super) fn holds_no_host_network(argv: &[String]) -> bool {
    let options = argv.iter().take_while(|argument| *argument != "--");
    let mut unshared = false;
    for option in options {
        match option.as_str() {
            "--unshare-all" | "--unshare-net" => unshared = true,
            "--share-net" => return false,
            _ => {}
        }
    }
    unshared
}

/// The relay bound into the box. The socket must sit directly in the
/// private directory, which the box already has, and the relay must be a
/// regular file named by its canonical path.
fn broker_argv(broker: &Broker, private_root: &Path) -> Result<Vec<String>, RestrictedPytestError> {
    let regular = std::fs::symlink_metadata(&broker.forwarder)
        .is_ok_and(|metadata| metadata.file_type().is_file());
    if broker.port == 0
        || broker.socket.parent() != Some(private_root)
        || !broker.forwarder.is_absolute()
        || !regular
        || broker.forwarder.canonicalize().ok().as_deref() != Some(broker.forwarder.as_path())
    {
        return Err(invalid());
    }
    Ok(vec![
        "--ro-bind".to_owned(),
        broker.forwarder.to_string_lossy().into_owned(),
        EGRESS_FORWARDER_IN_BOX.to_owned(),
    ])
}

/// The linked worktree's shared directory and its overlay layers, when the
/// request names all three, each apart from the other run directories.
fn shared_layers(
    input: &Input,
) -> Result<Option<(&super::workspace_linked::LinkedGit, &Path, &Path)>, RestrictedPytestError> {
    match (&input.linked_git, &input.shared_upper, &input.shared_work) {
        (None, None, None) => Ok(None),
        (Some(linked), Some(upper), Some(work)) => {
            let others = [input.private_root.as_path(), &input.upper, &input.work];
            let linked = linked.with_layers(&input.workspace, &[upper, work], &others)?;
            Ok(Some((linked, upper, work)))
        }
        _ => Err(invalid()),
    }
}

/// Remove an overlay root. The kernel leaves a work directory's inner
/// directory unreadable, so every one the root holds is made traversable
/// first: a linked worktree mounts a second overlay beside the first, and a
/// root whose shared layers are left behind keeps the whole run on disk.
pub fn remove_overlay_root(root: &Path) {
    for work in [root.join("work"), root.join("shared").join("work")] {
        let inner = work.join("work");
        if inner
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_dir())
        {
            let _ = fs::set_permissions(&inner, fs::Permissions::from_mode(0o700));
        }
    }
    let _ = fs::remove_dir_all(root);
}

#[path = "workspace_linux_envelope.rs"]
mod envelope;
pub use envelope::{
    ENVELOPE_BROKER_SOCKET, ENVELOPE_HOOK_SOCKET, ENVELOPE_PROBE, ENVELOPE_TRUST_DIR,
    STRICT_VM_MARKER,
};

pub(super) fn evaluate(operation: &str, input: &Value) -> Option<Value> {
    if operation != "workspace_bubblewrap_argv" {
        return envelope::evaluate(operation, input);
    }
    let result = serde_json::from_value::<Input>(input.clone())
        .map_err(|_| invalid())
        .and_then(|input| workspace_argv(&input));
    Some(match result {
        Ok(value) => json!({"value": value}),
        Err(error) => crate::restricted_command::error_reply(error),
    })
}

#[cfg(test)]
#[path = "workspace_linux_tests.rs"]
mod tests;
