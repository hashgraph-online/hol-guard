//! Standalone native daemon (`daemon-serve-v1`).
//!
//! `guard-runtime daemon-serve` is the Guard daemon process itself: it binds
//! the loopback port, keeps the Guard home's auth secret and signed discovery
//! state, and serves every connection through the edge's native routes, with
//! the requests it does not answer replayed through the daemon's own Guard
//! CLI handler. No Python daemon process stays resident.
//!
//! The launcher writes one JSON line on standard input (see [`LaunchConfig`])
//! and closes it. Nothing secret travels in that line: the daemon loads the
//! auth secret from the Guard home, creating it when absent, exactly as every
//! daemon for one Guard home must share it.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use fs2::FileExt;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::reads::{dashboard_build_id, NativeReads, HANDSHAKE_SCHEMA};
use super::{serve, MAX_ACTIVE_CONNECTIONS, STALLED_WRITE_TIMEOUT};
use crate::daemon_policy_authority::{canonical_discovery_payload, hmac_sha256_raw};

#[path = "daemon_edge_dashboard_copy.rs"]
mod dashboard_copy;
pub(crate) use dashboard_copy::keep_dashboard;
#[path = "daemon_edge_exit_records.rs"]
mod exit_records;
#[path = "daemon_edge_resident_prewarm.rs"]
mod resident_prewarm;
#[path = "daemon_edge_resident_watch.rs"]
mod resident_watch;
#[path = "daemon_edge_runtime_copy.rs"]
mod runtime_copy;
#[path = "daemon_edge_workers.rs"]
mod workers;

pub(crate) const SERVE_COMMAND: &str = "daemon-serve";
pub(crate) const SERVE_FEATURE: &str = "daemon-serve-v1";
pub(super) const LAUNCH_SCHEMA: &str = "guard-daemon-serve-launch.v1";

const MAX_LAUNCH_BYTES: u64 = 64 * 1024;
const DISCOVERY_PROTOCOL_VERSION: i64 = 1;
const DISCOVERY_KEY_FILE: &str = "daemon-discovery-key";
pub(crate) const AUTH_SECRET_FILE: &str = "daemon-auth-token";
const STATE_FILE: &str = "daemon-state.json";
const STATE_WRITE_LOCK_FILE: &str = "daemon-state-write.lock";
#[cfg(unix)]
const PRIVATE_FILE_MODE: u32 = 0o600;
#[cfg(unix)]
const PRIVATE_DIR_MODE: u32 = 0o700;
const MAX_PRIVATE_FILE_BYTES: u64 = 4096;

const EXIT_USAGE: i32 = 2;
const EXIT_LISTENER: i32 = 3;
const EXIT_STATE: i32 = 4;

/// What the launcher tells a new daemon. `state` carries the facts only the
/// launcher knows (its package version, executable and runtime fingerprint);
/// the daemon adds its own process identity before signing.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LaunchConfig {
    schema: String,
    guard_home: String,
    #[serde(default = "default_host")]
    host: String,
    port: u16,
    store_path: String,
    source: String,
    busy_timeout_ms: u64,
    #[serde(default)]
    dashboard_build: Option<String>,
    #[serde(default)]
    dashboard_dir: Option<String>,
    #[serde(default)]
    user_home: Option<String>,
    #[serde(default)]
    session_signals: Option<Vec<String>>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    daemon_fingerprint: Option<String>,
    cli_command: Vec<String>,
    #[serde(default)]
    launch_nonce: Option<String>,
    /// Run the daemon's background jobs (`daemon_edge_workers.rs`).
    #[serde(default)]
    workers: bool,
    /// Stop after this long with nothing served and no durable work held.
    #[serde(default)]
    idle_timeout_seconds: Option<f64>,
    /// The launcher process that waits on this one and holds its standard
    /// input open, where the platform cannot exec (Windows). The daemon names
    /// it as its pid and stops when that input closes.
    #[serde(default)]
    launcher_pid: Option<u32>,
    state: Map<String, Value>,
}

fn default_host() -> String {
    "127.0.0.1".to_owned()
}

impl LaunchConfig {
    pub(crate) fn parse(line: &[u8]) -> Option<Self> {
        let config: Self = serde_json::from_slice(line).ok()?;
        let reserved = [
            "guard_home",
            "host",
            "port",
            "pid",
            "started_at",
            "state_id",
            "auth_token_id",
            "process_start_marker",
            "user",
            "owner",
            "launch_nonce",
            "launch_generation",
            "generation",
            "discovery_protocol_version",
            "discovery_key_id",
            "state_signature",
        ];
        let valid = config.schema == LAUNCH_SCHEMA
            && Path::new(&config.guard_home).is_absolute()
            && Path::new(&config.store_path).is_absolute()
            && config
                .host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
            && !config.cli_command.is_empty()
            && config
                .launch_nonce
                .as_deref()
                .is_none_or(launch_nonce_is_valid)
            && !config
                .state
                .keys()
                .any(|key| reserved.contains(&key.as_str()));
        valid.then_some(config)
    }

    /// The handshake line the edge's native reads accept.
    fn handshake(&self, secret: &str) -> Vec<u8> {
        let mut handshake = Map::new();
        handshake.insert("schema".into(), HANDSHAKE_SCHEMA.into());
        handshake.insert(format!("{}_{}", "auth", "token"), secret.into());
        handshake.insert("guard_home".into(), self.guard_home.clone().into());
        handshake.insert("store_path".into(), self.store_path.clone().into());
        handshake.insert("source".into(), self.source.clone().into());
        handshake.insert("busy_timeout_ms".into(), self.busy_timeout_ms.into());
        let optional = [
            (
                "dashboard_build",
                self.dashboard_build
                    .clone()
                    .or_else(|| {
                        let dir = self.dashboard_dir.as_deref()?;
                        dashboard_build_id(Path::new(dir))
                    })
                    .map(Value::from),
            ),
            ("dashboard_dir", self.dashboard_dir.clone().map(Value::from)),
            ("user_home", self.user_home.clone().map(Value::from)),
            (
                "session_signals",
                self.session_signals.clone().map(Value::from),
            ),
            ("cwd", self.cwd.clone().map(Value::from)),
            (
                "daemon_fingerprint",
                self.daemon_fingerprint.clone().map(Value::from),
            ),
        ];
        for (name, value) in optional {
            if let Some(value) = value {
                handshake.insert(name.into(), value);
            }
        }
        handshake.insert("cli_command".into(), self.cli_command.clone().into());
        serde_json::to_vec(&Value::Object(handshake)).unwrap_or_default()
    }
}

/// Stops the daemon once the launcher that holds its standard input open
/// exits, however it exits: the input then reaches end of file.
fn exit_when_launcher_leaves(home: PathBuf, reads: Arc<NativeReads>) {
    let spawned = std::thread::Builder::new()
        .name("daemon-launcher-watch".to_owned())
        .spawn(move || {
            let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
            reads.close_intake();
            exit_records::exiting(&home, "launcher_input_closed");
            exit_records::drain_settled(&reads);
            std::process::exit(0);
        });
    if spawned.is_err() {
        std::process::exit(EXIT_USAGE);
    }
}

fn launch_nonce_is_valid(nonce: &str) -> bool {
    nonce.len() == 64
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `daemon-serve --guard-home H --port P`: both repeat the launch
/// configuration so process inventory can name the daemon from its command
/// line alone, as it does a Python daemon's.
pub(super) fn parse_args(args: &[String]) -> Option<(String, u16)> {
    match args {
        [home_flag, home, port_flag, port]
            if home_flag == "--guard-home" && port_flag == "--port" =>
        {
            Some((home.clone(), port.parse().ok()?))
        }
        _ => None,
    }
}

pub(crate) fn run(args: &[String]) -> i32 {
    // Leave the launcher's session so its process-group cleanup never
    // reaches the daemon it handed off. A group leader cannot, and needs not.
    #[cfg(unix)]
    let _ = nix::unistd::setsid();
    let Some((arg_home, arg_port)) = parse_args(args) else {
        crate::runtime_output::stderr_line(format_args!(
            "usage: guard-runtime daemon-serve --guard-home H --port P < launch.json"
        ));
        return EXIT_USAGE;
    };
    let mut line = Vec::new();
    if io::stdin()
        .lock()
        .take(MAX_LAUNCH_BYTES)
        .read_until(b'\n', &mut line)
        .is_err()
    {
        exit_records::start_failed(Path::new(&arg_home), "launch_input_unreadable");
        return EXIT_USAGE;
    }
    let Some(config) = LaunchConfig::parse(line.trim_ascii()) else {
        crate::runtime_output::stderr_line(format_args!(
            "daemon-serve: the launch configuration is invalid"
        ));
        exit_records::start_failed(Path::new(&arg_home), "launch_config_invalid");
        return EXIT_USAGE;
    };
    if config.guard_home != arg_home || config.port != arg_port {
        crate::runtime_output::stderr_line(format_args!(
            "daemon-serve: the launch configuration names another daemon"
        ));
        exit_records::start_failed(Path::new(&arg_home), "launch_config_mismatch");
        return EXIT_USAGE;
    }
    let home = PathBuf::from(&config.guard_home);
    // A panic anywhere from here on, while starting as while serving, is
    // recorded with its location before it carries on unwinding.
    exit_records::serve_recording_panic(&home, || start_and_serve(&home, &config))
}

/// Everything after the launch configuration is accepted: publish the
/// daemon's state, start its workers, report ready and serve.
fn start_and_serve(home: &Path, config: &LaunchConfig) -> i32 {
    let home = home.to_path_buf();
    // Before any thread starts, so every later thread inherits the block.
    let reads = Arc::new(NativeReads::new(None));
    exit_records::record_termination(home.clone(), Arc::clone(&reads));
    if config.workers {
        // The worker host's first step runs this runtime's kept copy; place it
        // and pay its first run while the host's own start is under way.
        runtime_copy::prime_in_background(&home);
    }
    // Pin the dashboard before reporting ready: the launcher that unpacked it
    // may exit, and remove it, once this daemon's state is published.
    if let Some(dir) = config.dashboard_dir.as_deref() {
        dashboard_build_id(Path::new(dir));
    }
    if let Some(version) = config.state.get("package_version").and_then(Value::as_str) {
        super::set_package_version(version);
    }
    let host: IpAddr = config
        .host
        .parse()
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let listener = match TcpListener::bind(SocketAddr::new(host, config.port)) {
        Ok(listener) => listener,
        Err(error) => {
            crate::runtime_output::stderr_line(format_args!(
                "daemon-serve: cannot listen: {error}"
            ));
            exit_records::start_failed(&home, "listen_failed");
            return EXIT_LISTENER;
        }
    };
    super::widen_backlog(&listener);
    let Ok(port) = listener.local_addr().map(|address| address.port()) else {
        exit_records::start_failed(&home, "listener_address_unavailable");
        return EXIT_LISTENER;
    };
    let pid = config
        .launcher_pid
        .filter(|pid| *pid != 0)
        .unwrap_or_else(std::process::id);
    let Published { secret, state_id } = match publish(&home, config, port, pid) {
        Ok(published) => published,
        Err(error) => {
            crate::runtime_output::stderr_line(format_args!(
                "daemon-serve: cannot publish daemon state: {error}"
            ));
            exit_records::start_failed(&home, "publish_failed");
            return EXIT_STATE;
        }
    };
    // The daemons before this one that stopped without saying why are named
    // before this one's own start is journaled.
    super::lifecycle::record_unclean_exits(&home);
    // Each start step is journaled, so a slow cold start names the step that spent it.
    super::lifecycle::record(&home, "published", None, None, Some(port));
    reads.mark_standalone();
    if let Some(state) = crate::daemon_policy_authority::load_authenticated_daemon_state(&home) {
        reads.set_published_state(state);
    }
    if config.launcher_pid.is_some_and(|pid| pid != 0) {
        reads.set_launcher_pid(pid);
        exit_when_launcher_leaves(home.clone(), Arc::clone(&reads));
    }
    reads.accept_handshake(&config.handshake(&secret));
    drop(secret);
    // The runtime row names the same id the published state does: repair
    // proves the row belongs to this daemon by comparing the two.
    let session_id = state_id;
    if config.workers {
        // Guard-owned hooks and launchers are brought in line with this
        // runtime before the daemon reports ready, as its start always did,
        // unless the reconcile outlasts its ready wait.
        let reconcile =
            workers::reconcile_beside(&reads, config.user_home.clone(), home.clone(), port);
        let registration = workers::Registration {
            session_id: session_id.clone(),
            guard_home: home.clone(),
            host: config.host.clone(),
            port,
            started_at: now_iso(),
        };
        workers::start(&reads, registration.clone());
        super::lifecycle::record(&home, "workers_started", None, None, None);
        let pending = workers::settle_before_ready(reconcile, &home);
        if let Some(timeout) = idle_timeout(config.idle_timeout_seconds) {
            workers::exit_when_idle(&reads, &registration, timeout, pending);
        }
    }
    warm_hook_worker(&reads, port, pid, &home);
    super::lifecycle::record(&home, "hook_worker_warming", None, None, None);
    if config.workers {
        resident_prewarm::prewarm_resident(&home);
        resident_watch::start(&home);
        resident_prewarm::ensure_native_schema_beside(&home);
    }
    // Off the decision path, and a no-op with no served provider. It runs without the workers
    // too, so a fixture provider's queued lookups are sent by a daemon that starts none.
    super::reads::start_provider_lookup_pass(&reads);
    crate::runtime_output::stdout_line(format_args!("{}", json!({"port": port, "pid": pid})));
    let _ = io::stdout().flush();
    reads.mark_ready();
    super::lifecycle::record(&home, "ready", None, Some(&session_id), Some(port));
    let result = serve(
        &listener,
        MAX_ACTIVE_CONNECTIONS,
        STALLED_WRITE_TIMEOUT,
        Arc::clone(&reads),
    );
    exit_records::drain_settled(&reads);
    match result {
        Ok(()) => {
            exit_records::exiting(&home, "listener_closed");
            0
        }
        Err(error) => {
            crate::runtime_output::stderr_line(format_args!(
                "daemon-serve: listener failed: {error}"
            ));
            exit_records::exiting(&home, "listener_failed");
            EXIT_LISTENER
        }
    }
}

/// The idle timeout a launch asked for. A value that is not finite and
/// positive, or too large for a `Duration`, means no idle exit; it never
/// panics the starting daemon.
fn idle_timeout(seconds: Option<f64>) -> Option<std::time::Duration> {
    seconds
        .filter(|seconds| seconds.is_finite() && *seconds > 0.0)
        .and_then(|seconds| std::time::Duration::try_from_secs_f64(seconds).ok())
}

/// Ensures the Guard home's discovery key and auth secret, then writes the
/// signed daemon state naming this process. Returns the auth secret.
/// Builds the resident's hook worker in the background, so the first hook
/// does not pay for the library's start inside its own deadline.
///
/// Records `hook_worker_warmed` when the warm-up ends, so a launcher can
/// wait for the worker before it starts an agent whose hooks keep their own
/// short deadline: `ok` when it built the worker, `unavailable` when it
/// could not, and `timeout` when the call got no answer in time and may
/// still be running in the resident.
fn warm_hook_worker(reads: &Arc<NativeReads>, port: u16, pid: u32, home: &Path) {
    let Some(config) = reads.config() else {
        return;
    };
    let home = home.to_path_buf();
    let failure_home = home.clone();
    super::reads::set_hook_worker_warming(true);
    let spawned = std::thread::Builder::new()
        .name("hook-warm".to_owned())
        .spawn(move || {
            let args = json!({
                "port": port,
                "daemon_pid": pid,
                "home_dir": config.user_home.clone(),
            });
            let warmed = super::library::call_resident_within(
                &config,
                "hook.warm",
                args,
                std::time::Duration::from_secs(60),
            );
            super::reads::set_hook_worker_warming(false);
            if warmed.is_ok() {
                super::library::start_evidence_writer(&config);
            }
            let outcome = match warmed {
                Ok(_) => "ok",
                Err(super::library::CallError::NoAnswer) => "timeout",
                Err(_) => "unavailable",
            };
            super::lifecycle::record(&home, "hook_worker_warmed", Some(outcome), None, None);
        });
    if spawned.is_err() {
        super::reads::set_hook_worker_warming(false);
        super::lifecycle::record(
            &failure_home,
            "hook_worker_warmed",
            Some("unavailable"),
            None,
            None,
        );
    }
}

/// What a publish hands the starting daemon: the shared auth secret and the
/// `state_id` the published state carries.
pub(crate) struct Published {
    pub(crate) secret: String,
    pub(crate) state_id: String,
}

pub(crate) fn publish(
    home: &Path,
    config: &LaunchConfig,
    port: u16,
    pid: u32,
) -> io::Result<Published> {
    ensure_private_directory(home)?;
    let _lock = StateWriteLock::acquire(home)?;
    let key = ensure_discovery_key(home)?;
    let secret = ensure_auth_secret(home)?;
    let payload = state_payload(home, config, port, pid, &secret);
    let state_id = payload
        .get("state_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("daemon state has no state_id"))?;
    let signed = sign_state(payload, &key)?;
    let text = serde_json::to_string_pretty(&Value::Object(signed)).map_err(io::Error::other)?;
    write_private_atomic(&home.join(STATE_FILE), text.as_bytes())?;
    Ok(Published { secret, state_id })
}

fn state_payload(
    home: &Path,
    config: &LaunchConfig,
    port: u16,
    pid: u32,
    secret: &str,
) -> Map<String, Value> {
    let mut payload = config.state.clone();
    let resolved = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    payload.insert(
        "guard_home".into(),
        plain_path_text(&resolved.to_string_lossy()).into(),
    );
    payload.insert("host".into(), config.host.clone().into());
    payload.insert("port".into(), port.into());
    payload.insert("pid".into(), pid.into());
    payload.insert("started_at".into(), now_iso().into());
    payload.insert("state_id".into(), random_hex(16).into());
    payload.insert(
        format!("{}_{}_id", "auth", "token"),
        hex::encode(Sha256::digest(secret.as_bytes())).into(),
    );
    if let Some(marker) = crate::codex_hook_identity::process_start_token(pid) {
        payload.insert("process_start_marker".into(), marker.into());
    }
    if let Some(owner) = crate::codex_hook_identity::process_owner_marker(pid) {
        payload.insert("user".into(), owner.clone().into());
        payload.insert("owner".into(), owner.into());
    }
    if let Some(nonce) = &config.launch_nonce {
        for field in ["launch_nonce", "launch_generation", "generation"] {
            payload.insert(field.into(), nonce.clone().into());
        }
    }
    // The launcher binds a Windows handoff to the process's creation time too.
    if let Some(created) = guard_runtime_windows_process::process_creation_time(pid) {
        payload.insert("process_creation_time".into(), created.into());
    }
    payload
}

/// The path as Python's `Path.resolve()` writes it: without the Windows
/// verbatim prefix that `fs::canonicalize` adds.
pub(crate) fn plain_path_text(path: &str) -> String {
    if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        path.strip_prefix(r"\\?\").unwrap_or(path).to_owned()
    }
}

/// `authenticate_daemon_state`: binds the payload to the discovery key.
pub(crate) fn sign_state(
    mut payload: Map<String, Value>,
    key: &str,
) -> io::Result<Map<String, Value>> {
    let key_bytes = hex::decode(key)
        .ok()
        .filter(|bytes| bytes.len() == 32)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed discovery key"))?;
    payload.insert(
        "discovery_protocol_version".into(),
        DISCOVERY_PROTOCOL_VERSION.into(),
    );
    payload.insert(
        "discovery_key_id".into(),
        hex::encode(Sha256::digest(&key_bytes)).into(),
    );
    let signature = hex::encode(hmac_sha256_raw(
        &key_bytes,
        &canonical_discovery_payload(&payload),
    ));
    payload.insert("state_signature".into(), signature.into());
    Ok(payload)
}

pub(crate) fn now_iso() -> String {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    crate::approval_gate_state::iso_from_epoch(elapsed.as_micros() as f64 / 1_000_000.0)
}

/// Writes `payload`, signed with the discovery key, as one private record of
/// the Guard home.
pub(crate) fn write_signed_record(
    home: &Path,
    file: &str,
    payload: Map<String, Value>,
) -> io::Result<()> {
    ensure_private_directory(home)?;
    let _lock = StateWriteLock::acquire(home)?;
    let key = ensure_discovery_key(home)?;
    let signed = sign_state(payload, &key)?;
    let text = serde_json::to_string_pretty(&Value::Object(signed)).map_err(io::Error::other)?;
    write_private_atomic(&home.join(file), text.as_bytes())
}

/// Replaces one private record of the Guard home with an empty tombstone.
pub(crate) fn write_record_tombstone(home: &Path, file: &str) -> io::Result<()> {
    ensure_private_directory(home)?;
    let _lock = StateWriteLock::acquire(home)?;
    write_private_atomic(&home.join(file), b"{}")
}

pub(crate) fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    if getrandom::fill(&mut buffer).is_err() {
        // No entropy means no unguessable identity; never publish a fixed one.
        std::process::exit(EXIT_STATE);
    }
    hex::encode(buffer)
}

pub(crate) fn ensure_private_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    set_private_directory(path)
}

/// Opening private files without following a link, and creating them
/// readable by this user only.
trait PrivateOpen {
    fn no_follow(&mut self) -> &mut Self;
    fn private_mode(&mut self) -> &mut Self;
}

#[cfg(unix)]
impl PrivateOpen for OpenOptions {
    fn no_follow(&mut self) -> &mut Self {
        std::os::unix::fs::OpenOptionsExt::custom_flags(self, libc::O_NOFOLLOW)
    }

    fn private_mode(&mut self) -> &mut Self {
        std::os::unix::fs::OpenOptionsExt::mode(self, PRIVATE_FILE_MODE)
    }
}

/// `FILE_FLAG_OPEN_REPARSE_POINT`: a link is opened as itself, then refused
/// as not a regular file. Files under the Guard home inherit the profile's
/// per-user access list.
#[cfg(windows)]
impl PrivateOpen for OpenOptions {
    fn no_follow(&mut self) -> &mut Self {
        std::os::windows::fs::OpenOptionsExt::custom_flags(self, 0x0020_0000)
    }

    fn private_mode(&mut self) -> &mut Self {
        self
    }
}

#[cfg(unix)]
fn set_private_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_DIR_MODE))
}

#[cfg(windows)]
fn set_private_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// A regular file this user owns that no one else can read or write.
#[cfg(unix)]
fn is_private_file(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    metadata.is_file()
        && metadata.uid() == nix::unistd::getuid().as_raw()
        && metadata.permissions().mode() & 0o077 == 0
}

#[cfg(windows)]
fn is_private_file(metadata: &fs::Metadata) -> bool {
    metadata.is_file() && !metadata.file_type().is_symlink()
}

/// The process-wide lock every daemon state writer takes
/// (`_guard_daemon_state_write_lock`).
pub(crate) struct StateWriteLock(File);

impl StateWriteLock {
    pub(crate) fn acquire(home: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .no_follow()
            .open(home.join(STATE_WRITE_LOCK_FILE))?;
        file.lock_exclusive()?;
        Ok(Self(file))
    }
}

impl Drop for StateWriteLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

/// The contents of a private regular file this user owns, or `None` when it
/// does not exist. Anything else (a link, another owner, open permissions) is
/// an error rather than a file to trust or replace.
fn read_private(path: &Path) -> io::Result<Option<String>> {
    let file = match OpenOptions::new().read(true).no_follow().open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !is_private_file(&metadata) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a private regular file",
        ));
    }
    let mut text = String::new();
    file.take(MAX_PRIVATE_FILE_BYTES)
        .read_to_string(&mut text)?;
    Ok(Some(text))
}

/// `ensure_daemon_discovery_key`.
pub(crate) fn ensure_discovery_key(home: &Path) -> io::Result<String> {
    let path = home.join(DISCOVERY_KEY_FILE);
    if let Some(existing) = read_private(&path)? {
        return Ok(existing.trim().to_owned());
    }
    let encoded = random_hex(32);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .private_mode()
        .no_follow()
        .open(&path)
    {
        Ok(mut file) => {
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
            Ok(encoded)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => read_private(&path)?
            .map(|raced| raced.trim().to_owned())
            .ok_or_else(|| io::Error::other("discovery key is not a private regular file")),
        Err(error) => Err(error),
    }
}

/// `ensure_guard_daemon_auth_token`: the Guard home's shared secret, created
/// only when absent. The caller holds the state write lock.
pub(crate) fn ensure_auth_secret(home: &Path) -> io::Result<String> {
    let path = home.join(AUTH_SECRET_FILE);
    if let Some(existing) = read_private(&path)? {
        let existing = existing.trim();
        if !existing.is_empty() {
            return Ok(existing.to_owned());
        }
    }
    let secret = random_hex(16);
    write_private_atomic(&path, secret.as_bytes())?;
    Ok(secret)
}

/// `_write_private_atomic_text`: a private temporary file beside `path`,
/// synced, then renamed over it.
pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temporary = parent.join(format!(".{name}.{}", random_hex(8)));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .private_mode()
            .no_follow()
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(all(test, unix))]
#[path = "daemon_edge_serve_tests.rs"]
mod tests;
