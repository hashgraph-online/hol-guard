//! The bubblewrap launch for a Linux session envelope (ADR 0032).
//!
//! The per-call box runs one command. The envelope runs a whole harness
//! session in the same kind of box: fresh namespaces, system roots
//! read-only, credential files hidden, and the workspace as the lower layer
//! of an overlay at its own path. On top of that it binds only what the
//! harness profile names: the harness's state directories read-write, its
//! configuration files read-only, the session's hook socket, and the broker
//! relay. Credential files below a bound state directory or executable
//! root are hidden as they are in the workspace. The Guard home, the rest of
//! the home directory and every other workspace are absent.
//!
//! The upper layer is never bound into the box: the launcher syncs it to the
//! workspace through `sync_session_overlay`, which checks every change.

use super::masks::{self, credential_masks, Unreadable};
use super::*;

/// Where the envelope sees its hook socket.
pub const ENVELOPE_HOOK_SOCKET: &str = "/run/guard-hook/session.sock";
/// Where the envelope sees the broker socket the relay connects to.
pub const ENVELOPE_BROKER_SOCKET: &str = "/run/guard-egress/broker.sock";
/// Where the envelope sees the broker's certificate files.
pub const ENVELOPE_TRUST_DIR: &str = "/run/guard-egress/trust";
/// Where the envelope sees the conformance probe (GSB-T213).
pub const ENVELOPE_PROBE: &str = "/run/guard-probe/hol-guard-runtime";
/// The file the strict provider's provisioning writes, as VM root, into the
/// VM it starts (ADR 0033). A premounted envelope runs only where it exists.
pub const STRICT_VM_MARKER: &str = "/etc/hol-guard/strict-vm";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeBroker {
    port: u16,
    socket: PathBuf,
    forwarder: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeInput {
    backend_executable: PathBuf,
    workspace: PathBuf,
    upper: PathBuf,
    work: PathBuf,
    exec_roots: Vec<PathBuf>,
    /// The harness profile's state directories, bound read-write.
    #[serde(default)]
    state_dirs: Vec<PathBuf>,
    /// The harness profile's configuration files, bound read-only.
    #[serde(default)]
    config_files: Vec<PathBuf>,
    #[serde(default)]
    hook_socket: Option<PathBuf>,
    #[serde(default)]
    broker: Option<EnvelopeBroker>,
    /// The directory holding the broker's certificate files, read-only.
    #[serde(default)]
    trust_dir: Option<PathBuf>,
    #[serde(default)]
    home: Option<PathBuf>,
    #[serde(default)]
    guard_home: Option<PathBuf>,
    /// Set inside the strict provider's VM, where VM root has already
    /// mounted the overlay at the workspace path (ADR 0033): the box binds
    /// that mount instead of building one, and maps its user to these ids.
    #[serde(default)]
    premounted: Option<BoxIds>,
    /// The runtime, bound read-only for `sandbox envelope --check` to run
    /// its conformance probe.
    #[serde(default)]
    probe: Option<PathBuf>,
    command: Vec<String>,
    /// Added to every request by the Python bridge; unused here.
    #[serde(default, rename = "search_path")]
    _search_path: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoxIds {
    uid: u32,
    gid: u32,
}

/// Whether `marker` is the strict provider's marker: a regular file owned
/// by root that no one else can write. A user-owned imitation is refused,
/// so the premounted mode is never taken outside the provider's VM.
fn strict_vm(marker: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(marker).is_ok_and(|metadata| {
        metadata.file_type().is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
    })
}

/// Whether `a` and `b` share no subtree.
fn apart(a: &Path, b: &Path) -> bool {
    !a.starts_with(b) && !b.starts_with(a)
}

/// Whether `path` is absolute and already canonical.
fn canonical(path: &Path) -> bool {
    path.is_absolute() && path.canonicalize().ok().as_deref() == Some(path)
}

fn secret(path: &Path) -> bool {
    path.to_str().is_none_or(|text| {
        crate::secret_path_probe::is_request_secret_path(text, None, None)
            // The envelope's own credential class, which the tree masks
            // withhold, names files the request classifier does not. Only
            // the file's own name is matched: a sidecar may sit in the
            // Guard home, a directory the class withholds from the tree.
            || path.file_name().and_then(|name| name.to_str()).is_some_and(|name| {
                crate::credential_patterns::patterns().iter().any(|pattern| {
                    regex::Regex::new(pattern).map_or(true, |found| found.is_match(name))
                })
            })
    })
}

/// A path the envelope may bind: canonical, apart from the workspace, the
/// overlay layers and the Guard home, never the home itself or above it,
/// and not secret-named.
fn bindable(input: &EnvelopeInput, path: &Path) -> bool {
    canonical(path)
        && [&input.workspace, &input.upper, &input.work]
            .iter()
            .all(|other| apart(path, other))
        && input
            .guard_home
            .as_deref()
            .is_none_or(|guard_home| apart(path, guard_home))
        && input
            .home
            .as_deref()
            .is_none_or(|home| !home.starts_with(path))
        && !secret(path)
}

/// A launcher file the envelope sees at a fixed path of its own: canonical,
/// apart from the workspace and the overlay layers, and not secret-named.
/// It may sit in the Guard home, whose own path stays hidden.
fn sidecar(input: &EnvelopeInput, path: &Path) -> bool {
    canonical(path)
        && [&input.workspace, &input.upper, &input.work]
            .iter()
            .all(|other| apart(path, other))
        && !secret(path)
}

fn socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    canonical(path)
        && std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket())
}

fn regular_file(path: &Path) -> bool {
    canonical(path)
        && std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
}

/// The mounts that hide every credential file and directory below `root`,
/// a directory bound whole into the envelope. A tree the walk cannot finish
/// is refused rather than bound with credentials showing.
fn tree_masks(root: &Path) -> Result<Vec<String>, RestrictedPytestError> {
    let found = credential_masks(root, Unreadable::Refuse).ok_or_else(|| {
        unavailable("The session envelope could not inspect all of a directory it binds.")
    })?;
    // Drop masks inside a hidden directory, which have nothing to mount over.
    let hidden: Vec<PathBuf> = found
        .iter()
        .filter(|(_, directory)| *directory)
        .map(|(path, _)| path.clone())
        .collect();
    let found = found
        .into_iter()
        .filter(|(path, _)| {
            !hidden
                .iter()
                .any(|directory| path != directory && path.starts_with(directory))
        })
        .collect();
    Ok(masks::mount_argv(found, Vec::new()))
}

fn bind(argv: &mut Vec<String>, option: &str, source: &Path, target: &str) {
    argv.extend([
        option.to_owned(),
        source.to_string_lossy().into_owned(),
        target.to_owned(),
    ]);
}

fn envelope_argv(input: &EnvelopeInput) -> Result<Vec<String>, RestrictedPytestError> {
    envelope_argv_in(input, Path::new(STRICT_VM_MARKER))
}

fn envelope_argv_in(
    input: &EnvelopeInput,
    marker: &Path,
) -> Result<Vec<String>, RestrictedPytestError> {
    if let Some(ids) = input.premounted {
        if !strict_vm(marker) {
            return Err(unavailable(
                "A premounted session envelope runs only inside the strict provider's VM.",
            ));
        }
        // The box user is never root: root in the box would be root over
        // the workspace share.
        if ids.uid == 0 || ids.gid == 0 {
            return Err(invalid());
        }
    }
    let layers = [&input.workspace, &input.upper, &input.work];
    if layers.iter().any(|path| !path.is_absolute())
        || input.command.is_empty()
        || !apart(&input.upper, &input.work)
        || [&input.upper, &input.work]
            .iter()
            .any(|path| !apart(path, &input.workspace))
    {
        return Err(invalid());
    }
    if input.guard_home.as_deref() == Some(input.workspace.as_path()) {
        return Err(unavailable(
            "The Guard home is this workspace, so the session envelope cannot hide it.",
        ));
    }
    // A linked worktree's shared Git directory would need a second session
    // overlay, which the envelope does not mount yet.
    if input.workspace.join(".git").is_file() {
        return Err(unavailable(
            "The session envelope does not run in a linked worktree yet.",
        ));
    }
    let backend = trusted_backend_executable(&input.backend_executable)
        .ok_or_else(|| unavailable("The workspace sandbox backend is not trusted."))?;
    let found = credential_masks(&input.workspace, Unreadable::Refuse).ok_or_else(|| {
        unavailable("The session envelope could not inspect all of the workspace.")
    })?;
    let (found, documents) = masks::settle(found, &input.workspace, input.guard_home.as_deref());
    // The workspace is already visible; every other executable root passes
    // the same checks as a state directory and has its credentials hidden.
    let exec_roots: Vec<PathBuf> = input
        .exec_roots
        .iter()
        .filter(|root| !root.starts_with(&input.workspace))
        .cloned()
        .collect();
    if exec_roots
        .iter()
        .any(|root| !bindable(input, root) || !root.is_dir())
    {
        return Err(invalid());
    }
    let mut overlays = Overlays::new(route::route());
    let mut argv = base_argv(&backend, &exec_roots);
    for root in &exec_roots {
        argv.extend(tree_masks(root)?);
    }
    for directory in &input.state_dirs {
        if !bindable(input, directory) || !directory.is_dir() {
            return Err(invalid());
        }
        let text = directory.to_string_lossy().into_owned();
        bind(&mut argv, "--bind", directory, &text);
        argv.extend(tree_masks(directory)?);
    }
    for file in &input.config_files {
        if !bindable(input, file) || !regular_file(file) {
            return Err(invalid());
        }
        let text = file.to_string_lossy().into_owned();
        bind(&mut argv, "--ro-bind", file, &text);
    }
    let workspace = input.workspace.to_string_lossy().into_owned();
    match input.premounted {
        // VM root mounted the overlay here; the box maps its own user to
        // the host user's ids, so copy-up runs as VM root outside the box
        // while the box holds no capability beyond its namespace.
        Some(ids) => {
            bind(&mut argv, "--bind", &input.workspace, &workspace);
            argv.extend([
                "--unshare-user".to_owned(),
                "--uid".to_owned(),
                ids.uid.to_string(),
                "--gid".to_owned(),
                ids.gid.to_string(),
            ]);
        }
        None => argv.extend(overlays.mount(&workspace, &input.upper, &input.work)),
    }
    argv.extend(masks::mount_argv(found, documents));
    if let Some(hook) = &input.hook_socket {
        if !socket(hook) || !sidecar(input, hook) {
            return Err(invalid());
        }
        bind(&mut argv, "--ro-bind", hook, ENVELOPE_HOOK_SOCKET);
    }
    if let Some(broker) = &input.broker {
        if broker.port == 0
            || !socket(&broker.socket)
            || !sidecar(input, &broker.socket)
            || !regular_file(&broker.forwarder)
        {
            return Err(invalid());
        }
        let Some(trust) = &input.trust_dir else {
            return Err(invalid());
        };
        if !trust.is_dir() || !sidecar(input, trust) {
            return Err(invalid());
        }
        bind(&mut argv, "--ro-bind", trust, ENVELOPE_TRUST_DIR);
        bind(
            &mut argv,
            "--ro-bind",
            &broker.socket,
            ENVELOPE_BROKER_SOCKET,
        );
        bind(
            &mut argv,
            "--ro-bind",
            &broker.forwarder,
            EGRESS_FORWARDER_IN_BOX,
        );
    }
    if let Some(probe) = &input.probe {
        if !regular_file(probe) || !sidecar(input, probe) {
            return Err(invalid());
        }
        bind(&mut argv, "--ro-bind", probe, ENVELOPE_PROBE);
    }
    argv.extend(["--chdir".to_owned(), workspace, "--".to_owned()]);
    if let Some(broker) = &input.broker {
        argv.extend([
            EGRESS_FORWARDER_IN_BOX.to_owned(),
            EGRESS_FORWARD_VERB.to_owned(),
            broker.port.to_string(),
            ENVELOPE_BROKER_SOCKET.to_owned(),
            "--".to_owned(),
        ]);
    }
    argv.extend(input.command.iter().cloned());
    if !holds_no_host_network(&argv) {
        return Err(invalid());
    }
    let argv = overlays.launched(argv);
    masks::fits(&argv)
        .then_some(argv)
        .ok_or_else(|| unavailable(masks::TOO_LONG))
}

pub(super) fn evaluate(operation: &str, input: &Value) -> Option<Value> {
    if operation != "session_envelope_argv" {
        return None;
    }
    let result = serde_json::from_value::<EnvelopeInput>(input.clone())
        .map_err(|_| invalid())
        .and_then(|input| envelope_argv(&input));
    Some(match result {
        Ok(value) => json!({"value": value}),
        Err(error) => crate::restricted_command::error_reply(error),
    })
}

#[cfg(test)]
#[path = "workspace_linux_envelope_tests.rs"]
mod tests;
