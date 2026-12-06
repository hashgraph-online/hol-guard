//! Zero-exposure secret execution runner behind `hol-guard secrets run`.
//!
//! - **Saved Vault Policy Is Authoritative:** CLI `--allow-host` can only
//!   narrow a secret's saved `allowed_hosts`; it can never invent or widen
//!   egress hosts for an unconfigured secret, and index load failures fail
//!   closed.
//! - **Egress Broker Mode:** any secret with saved `allowed_hosts` is ALWAYS
//!   brokered via opaque single-run placeholders (`gvt_<32-hex>`) and the
//!   ephemeral loopback `VaultEgressBroker`.
//! - **Direct Env Mode (`--direct-env`):** permitted ONLY for secrets that have
//!   no `allowed_hosts` AND whose saved Vault policy explicitly sets
//!   `allow_direct_env: true`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::secret_reference::SecretReference;
use crate::secret_store_platform;
use crate::vault_egress_broker::{mint_placeholder_token, BrokerSecret, VaultEgressBroker};
use crate::vault_routes::{
    index_build_native_reference, vault_index_lock, vault_load_index, vault_normalize_allowed_hosts,
};

const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_SECRET_BYTES: usize = 16 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 120;
const MAX_TIMEOUT_SECS: u64 = 600;
const MAX_BINDINGS: usize = 128;
const MAX_ENV_GUARD_BYTES: usize = 256 * 1024;
const READER_DRAIN_GRACE: Duration = Duration::from_millis(500);

const SAFE_INHERITED_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "VIRTUAL_ENV",
    "PYTHONPATH",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunOptions {
    pub(crate) env_file: Option<String>,
    pub(crate) scope: Option<String>,
    pub(crate) keys: Vec<String>,
    pub(crate) refs: Vec<(String, String)>,
    pub(crate) allow_hosts: Vec<String>,
    pub(crate) direct_env: bool,
    pub(crate) timeout_secs: u64,
    pub(crate) program: String,
    pub(crate) args: Vec<String>,
}

pub(crate) trait SecretValueReader {
    fn read_secret(&self, account: &str) -> Result<Option<Zeroizing<String>>, String>;
}

pub(crate) struct PlatformSecretReader;

impl SecretValueReader for PlatformSecretReader {
    fn read_secret(&self, account: &str) -> Result<Option<Zeroizing<String>>, String> {
        secret_store_platform::read(account).map(|opt| opt.map(|secret| secret.into_inner()))
    }
}

struct SavedPolicy {
    allowed_hosts: Vec<String>,
    allow_direct_env: bool,
}

struct ResolvedBinding {
    var_name: String,
    reference: String,
    digest: String,
    value: Zeroizing<String>,
    allowed_hosts: Vec<String>,
    allow_direct_env: bool,
}

fn validate_env_var(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || name.as_bytes()[0].is_ascii_digit()
    {
        return Err("secret_destination_invalid".to_owned());
    }
    Ok(())
}

/// Parses a value-free `.env.guard` map (`VAR=guard-secret://native/...`).
/// Refuses any non-comment line holding a plaintext value.
pub(crate) fn parse_env_guard_file(path: &Path) -> Result<Vec<(String, String)>, String> {
    let meta = fs::metadata(path).map_err(|_| "vault_env_guard_not_found".to_owned())?;
    if !meta.is_file() || meta.len() as usize > MAX_ENV_GUARD_BYTES {
        return Err("vault_env_guard_invalid".to_owned());
    }
    let content = fs::read_to_string(path).map_err(|_| "vault_env_guard_unreadable".to_owned())?;
    let mut bindings = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((left, right)) = trimmed.split_once('=') else {
            return Err("vault_env_guard_invalid".to_owned());
        };
        let var = left.trim();
        let reference = right.trim().trim_matches('"').trim_matches('\'');
        validate_env_var(var)?;
        if !reference.starts_with("guard-secret://") {
            return Err("vault_env_guard_plaintext_rejected".to_owned());
        }
        SecretReference::parse(reference)?;
        bindings.push((var.to_owned(), reference.to_owned()));
        if bindings.len() > MAX_BINDINGS {
            return Err("vault_run_binding_limit_exceeded".to_owned());
        }
    }
    if bindings.is_empty() {
        return Err("vault_env_guard_empty".to_owned());
    }
    Ok(bindings)
}

fn collect_raw_bindings(options: &RunOptions) -> Result<Vec<(String, String)>, String> {
    let mut ordered: BTreeMap<String, String> = BTreeMap::new();
    if let Some(env_file) = &options.env_file {
        for (var, reference) in parse_env_guard_file(Path::new(env_file))? {
            ordered.insert(var, reference);
        }
    } else if options.refs.is_empty() && options.keys.is_empty() {
        let default_map = Path::new(".env.guard");
        if default_map.is_file() {
            for (var, reference) in parse_env_guard_file(default_map)? {
                ordered.insert(var, reference);
            }
        }
    }
    if !options.keys.is_empty() {
        let scope = options.scope.as_deref().unwrap_or("default");
        for key in &options.keys {
            validate_env_var(key)?;
            let parsed = index_build_native_reference(scope, key, "value")?;
            ordered.insert(key.clone(), parsed.to_string());
        }
    }
    for (var, reference) in &options.refs {
        validate_env_var(var)?;
        let parsed = SecretReference::parse(reference)?;
        if parsed.provider != "native" {
            return Err("secret_provider_managed_by_connection".to_owned());
        }
        ordered.insert(var.clone(), parsed.to_string());
    }
    if ordered.is_empty() {
        return Err("vault_run_no_secrets_specified".to_owned());
    }
    if ordered.len() > MAX_BINDINGS {
        return Err("vault_run_binding_limit_exceeded".to_owned());
    }
    Ok(ordered.into_iter().collect())
}

/// CLI `--allow-host` may ONLY narrow an already-saved Vault allowlist.
/// It can never invent or widen egress hosts for an unconfigured secret.
fn resolve_effective_hosts(
    saved_hosts: &[String],
    cli_hosts: &[String],
) -> Result<Vec<String>, String> {
    if saved_hosts.is_empty() {
        return Ok(Vec::new());
    }
    if cli_hosts.is_empty() {
        return Ok(saved_hosts.to_vec());
    }
    let allowed: Vec<String> = cli_hosts
        .iter()
        .filter(|host| saved_hosts.iter().any(|saved| saved == *host))
        .cloned()
        .collect();
    if allowed.is_empty() {
        return Err("vault_egress_host_narrowing_empty".to_owned());
    }
    Ok(allowed)
}

pub(crate) fn run_with_reader(
    guard_home: &Path,
    reader: &dyn SecretValueReader,
    options: &RunOptions,
) -> Value {
    match execute_run(guard_home, reader, options) {
        Ok(answer) => answer,
        Err(error) => json!({
            "ok": false,
            "error": error,
        }),
    }
}

fn execute_run(
    guard_home: &Path,
    reader: &dyn SecretValueReader,
    options: &RunOptions,
) -> Result<Value, String> {
    if options.program.is_empty()
        || options.program.len() > 4096
        || options.program.chars().any(char::is_control)
    {
        return Err("secret_program_invalid".to_owned());
    }
    let cli_hosts = vault_normalize_allowed_hosts(&options.allow_hosts)?;
    let raw_bindings = collect_raw_bindings(options)?;

    // Fail closed if the Vault policy index cannot be loaded.
    let saved_policies: HashMap<String, SavedPolicy> = {
        let _guard = vault_index_lock();
        vault_load_index(guard_home)?
            .references
            .into_iter()
            .map(|r| {
                let policy = SavedPolicy {
                    allowed_hosts: r.allowed_hosts,
                    allow_direct_env: r.allow_direct_env,
                };
                (r.reference_digest, policy)
            })
            .collect()
    };

    let mut bindings = Vec::with_capacity(raw_bindings.len());
    for (var_name, ref_text) in raw_bindings {
        let parsed = SecretReference::parse(&ref_text)?;
        if parsed.provider != "native" {
            return Err("secret_provider_managed_by_connection".to_owned());
        }
        let digest = parsed.canonical_digest();
        let value = reader
            .read_secret(&digest)?
            .ok_or_else(|| "native_secret_reference_missing".to_owned())?;
        if options
            .args
            .iter()
            .any(|arg| !value.is_empty() && arg.contains(value.as_str()))
        {
            return Err("secret_argument_refused".to_owned());
        }
        let saved = saved_policies.get(&digest);
        let saved_hosts = saved.map(|p| p.allowed_hosts.as_slice()).unwrap_or(&[]);
        let allow_direct_env = saved.map(|p| p.allow_direct_env).unwrap_or(false);
        let effective_hosts = resolve_effective_hosts(saved_hosts, &cli_hosts)?;
        bindings.push(ResolvedBinding {
            var_name,
            reference: parsed.to_string(),
            digest,
            value,
            allowed_hosts: effective_hosts,
            allow_direct_env,
        });
    }

    for binding in &bindings {
        if binding.allowed_hosts.is_empty() {
            if !options.direct_env {
                return Err("vault_egress_hosts_required".to_owned());
            }
            if !binding.allow_direct_env {
                return Err("vault_direct_env_not_permitted".to_owned());
            }
        }
    }

    let mut broker_secrets = Vec::new();
    let mut env_pairs: Vec<(String, Zeroizing<String>)> = Vec::new();
    let mut used_direct_env = false;
    let (mut has_openai_host, mut has_anthropic_host) = (false, false);

    for binding in &bindings {
        if !binding.allowed_hosts.is_empty() {
            let placeholder = mint_placeholder_token()?;
            has_openai_host |= binding.allowed_hosts.iter().any(|h| h == "api.openai.com");
            has_anthropic_host |= binding
                .allowed_hosts
                .iter()
                .any(|h| h == "api.anthropic.com");
            env_pairs.push((
                binding.var_name.clone(),
                Zeroizing::new(placeholder.clone()),
            ));
            broker_secrets.push(BrokerSecret {
                placeholder,
                value: binding.value.clone(),
                allowed_hosts: binding.allowed_hosts.clone(),
            });
        } else {
            used_direct_env = true;
            env_pairs.push((binding.var_name.clone(), binding.value.clone()));
        }
    }

    let broker = (!broker_secrets.is_empty())
        .then(|| VaultEgressBroker::start(broker_secrets))
        .transpose()?;

    let mut command = Command::new(&options.program);
    command.args(&options.args);
    command.env_clear();
    for safe_var in SAFE_INHERITED_ENV {
        if let Some(val) = std::env::var_os(safe_var) {
            command.env(safe_var, val);
        }
    }
    if let Some(active_broker) = &broker {
        let base = active_broker.base_url();
        command.env("GUARD_VAULT_BROKER_URL", &base);
        command.env("GUARD_VAULT_HTTPS_BASE", format!("{base}/https"));
        if has_openai_host {
            command.env("OPENAI_BASE_URL", format!("{base}/https/api.openai.com/v1"));
        }
        if has_anthropic_host {
            command.env(
                "ANTHROPIC_BASE_URL",
                format!("{base}/https/api.anthropic.com"),
            );
        }
    }
    for (var, val) in &env_pairs {
        command.env(var, val.as_str());
    }
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|_| "secret_child_spawn_failed".to_owned())?;
    let stdout_rx = spawn_reader(child.stdout.take().ok_or("secret_child_output_failed")?);
    let stderr_rx = spawn_reader(child.stderr.take().ok_or("secret_child_output_failed")?);

    let deadline =
        Instant::now() + Duration::from_secs(options.timeout_secs.clamp(1, MAX_TIMEOUT_SECS));
    let status = wait_bounded(&mut child, deadline)?;
    let drain_deadline = deadline.min(Instant::now() + READER_DRAIN_GRACE);
    let raw_stdout = recv_bounded(stdout_rx, drain_deadline);
    let raw_stderr = recv_bounded(stderr_rx, drain_deadline);

    let broker_stats = broker.map(VaultEgressBroker::stop);

    let secret_slices: Vec<&str> = bindings.iter().map(|b| b.value.as_str()).collect();
    let (stdout, stdout_redacted) = redact_stream(raw_stdout, &secret_slices);
    let (stderr, stderr_redacted) = redact_stream(raw_stderr, &secret_slices);

    let mode = match (broker_stats.is_some(), used_direct_env) {
        (true, true) => "mixed",
        (true, false) => "egress-broker",
        (false, _) => "direct-env",
    };
    let references: Vec<Value> = bindings
        .iter()
        .map(|b| {
            json!({"var": b.var_name, "reference": b.reference, "reference_digest": b.digest, "allowed_hosts": b.allowed_hosts})
        })
        .collect();
    let redacted = stdout_redacted
        || stderr_redacted
        || broker_stats
            .as_ref()
            .is_some_and(|s| s.redacted_responses > 0);
    Ok(json!({
        "ok": true, "mode": mode, "status": status, "redacted": redacted,
        "broker_forwarded": broker_stats.as_ref().map(|s| s.forwarded).unwrap_or(0),
        "broker_blocked": broker_stats.as_ref().map(|s| s.blocked).unwrap_or(0),
        "references": references, "stdout": stdout, "stderr": stderr,
    }))
}

fn spawn_reader(mut reader: impl Read + Send + 'static) -> mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut output = Vec::with_capacity(MAX_OUTPUT_BYTES.min(8192));
        let mut buffer = [0_u8; 8192];
        let mut truncated = false;
        while let Ok(count) = reader.read(&mut buffer) {
            if count == 0 {
                break;
            }
            if output.len() < MAX_OUTPUT_BYTES {
                let keep = (MAX_OUTPUT_BYTES - output.len()).min(count);
                output.extend_from_slice(&buffer[..keep]);
                truncated |= keep < count;
            } else {
                truncated = true;
            }
        }
        let _ = tx.send((output, truncated));
    });
    rx
}

fn recv_bounded(rx: mpsc::Receiver<(Vec<u8>, bool)>, deadline: Instant) -> (Vec<u8>, bool) {
    let wait = deadline.saturating_duration_since(Instant::now());
    rx.recv_timeout(wait).unwrap_or_else(|_| (Vec::new(), true))
}

fn exit_status_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

fn wait_bounded(child: &mut Child, deadline: Instant) -> Result<i32, String> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(exit_status_code(status)),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("secret_child_timeout".to_owned());
            }
            Err(_) => return Err("secret_child_wait_failed".to_owned()),
        }
    }
}

/// Redacts ALL secret values across the full captured buffer FIRST, then drops
/// the trailing overlap window when truncated so no secret spanning the cut
/// can escape as a partial prefix.
pub(crate) fn redact_stream(raw: (Vec<u8>, bool), secrets: &[&str]) -> (String, bool) {
    let (bytes, truncated) = raw;
    let mut full = String::from_utf8_lossy(&bytes).into_owned();
    let mut redacted = false;
    for secret in secrets {
        if !secret.is_empty() && full.contains(secret) {
            full = full.replace(secret, "[REDACTED]");
            redacted = true;
        }
    }
    if truncated {
        let safe_bytes = MAX_OUTPUT_BYTES.saturating_sub(MAX_SECRET_BYTES.saturating_sub(1));
        if full.len() > safe_bytes {
            let mut cut = safe_bytes;
            while cut > 0 && !full.is_char_boundary(cut) {
                cut -= 1;
            }
            full.truncate(cut);
        }
        full.push_str("\n[OUTPUT_TRUNCATED]");
    }
    (full, redacted)
}

pub(crate) fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

#[cfg(test)]
#[path = "vault_run_tests.rs"]
mod tests;
