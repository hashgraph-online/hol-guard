//! The broker session a contained run reaches the network through
//! (GSB-T065, T070, T071).
//!
//! With the egress broker on for the harness, the sink asks the resident for
//! the session of this agent session and workspace before it starts the
//! box. The reply names the broker's loopback port, the proxy URL with the
//! session's secret, and the box authority's certificate. The box gets them
//! through its environment only:
//!
//! - the proxy URL in every proxy variable the common clients read;
//! - a trust bundle in the box's private directory, the host's public roots
//!   with the box authority appended, named by every CA variable those
//!   clients read. The authority is never added to the host's trust store.
//!
//! The box profile then allows exactly the broker's port. A client that
//! ignores the proxy settings has no other route and fails.
//!
//! The broker lives in the resident, so the sink holds a client lease on it
//! for the whole run. A harness whose hooks reach Guard over the daemon, such
//! as Oh My Pi, holds no lease of its own; without the sink's, the resident
//! may not be running when the session is asked for, or may stop mid-run and
//! take the session with it. When no running resident answers, the request
//! goes through the lease, which starts one.
//!
//! Every miss is the network the box had before the broker: none. The gate
//! is off, no resident could be reached or started, it answered late or it
//! refused, and the sink starts the box with no egress session at all (S7).

use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use super::Arguments;
use crate::codex_hook_bridge_direct::STATE_DIRECTORY;
use crate::guard_store_egress_session::METHOD;
use crate::local_store_read::STORE_FILE_NAME;

/// How long the sink waits for the session. The first session of a resident
/// starts the broker and may create its authority.
const SESSION_BUDGET_MS: u64 = 1500;
/// How long the sink waits in all when the resident has to be started first.
const COLD_SESSION_BUDGET_MS: u64 = 5000;
const SOURCE: &str = "contained-workspace-sink";
/// The box's trust bundle and the authority alone, inside the box's private
/// temporary directory.
const BUNDLE_FILE: &str = "guard-egress-bundle.pem";
const AUTHORITY_FILE: &str = "guard-egress-authority.pem";
const MAX_SYSTEM_BUNDLE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CERTIFICATE_BYTES: usize = 8 * 1024;
/// The host's public roots, by platform layout, first readable one wins.
const SYSTEM_BUNDLES: &[&str] = &[
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];
/// Proxy variables, in both spellings clients read.
const PROXY_VARIABLES: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "npm_config_proxy",
    "npm_config_https_proxy",
    "YARN_HTTP_PROXY",
    "YARN_HTTPS_PROXY",
    "CARGO_HTTP_PROXY",
];
/// Variables that replace a client's trust store: they get the full bundle.
const BUNDLE_VARIABLES: &[&str] = &[
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "PIP_CERT",
    "GIT_SSL_CAINFO",
    "CARGO_HTTP_CAINFO",
    "YARN_CA_FILE_PATH",
    "DENO_CERT",
    "npm_config_cafile",
    "AWS_CA_BUNDLE",
];
/// Variables that add to a client's trust store: they get the authority.
const EXTRA_VARIABLES: &[&str] = &["NODE_EXTRA_CA_CERTS"];
/// Switches a client needs before it reads the proxy variables at all:
/// Node's built-in `fetch` and `http` ignore them unless this is set.
const SWITCH_VARIABLES: &[(&str, &str)] = &[("NODE_USE_ENV_PROXY", "1")];
/// The variables the code host's CLI reads its token from. While the broker
/// lends the code-host API token, the box gets a placeholder here so the CLI
/// runs unmodified; the broker removes it from every request (GSB-T083).
pub(super) const CODE_HOST_TOKEN_VARIABLES: &[&str] = &["GH_TOKEN", "GITHUB_TOKEN"];
/// Grants nothing anywhere: it is not a credential the code host issued.
pub(super) const CODE_HOST_PLACEHOLDER: &str = "hol-guard-broker-lends-this-token";
/// The URL schemes Git reads as SSH, as the resident accepts them.
const SSH_SCHEMES: &[&str] = &["ssh", "git+ssh", "ssh+git"];
/// At most this many SSH remote host spellings are rewritten for one run.
const MAX_GIT_SSH_HOSTS: usize = 32;
/// The most local remotes the box's Git configuration rewrites.
const MAX_OUTBOX_REMOTES: usize = 32;
/// npm reads a setting from `npm_config_<key>`, and keeps a `//host/path/`
/// key as written. The box gets the placeholder under each lent registry's
/// key, which outranks the token in the person's `.npmrc` (GSB-T084).
const NPM_CONFIG_PREFIX: &str = "npm_config_";
const NPM_TOKEN_SUFFIX: &str = ":_authToken";
/// At most this many registry keys are set for one run.
const MAX_REGISTRY_TOKENS: usize = 8;
/// The box's own listeners are reached directly, never through the broker.
const NO_PROXY: &str = "localhost,127.0.0.1,::1";
/// With development services pinned, `localhost` goes through the broker,
/// which tunnels only to the pinned ports. The box's own listeners stay
/// direct by address.
const NO_PROXY_PINNED: &str = "127.0.0.1,::1";

/// One run's egress session.
pub(super) struct Egress {
    pub(super) port: u16,
    proxy_url: Zeroizing<String>,
    certificate_pem: String,
    pinned_local: bool,
    /// Pinned code hosts whose SSH remotes the box's git fetches over
    /// HTTPS through the broker instead (GSB-T082).
    git_ssh_hosts: Vec<String>,
    /// The broker lends the code-host API token, so the box's CLI gets the
    /// placeholder.
    code_host_token: bool,
    /// The npm `//host/path/` keys of the registries the broker lends a
    /// token to; each gets the placeholder.
    registry_tokens: Vec<String>,
    /// The lent cloud key pair's placeholder view (GSB-T220).
    cloud: Option<cloud::Cloud>,
    /// Local remotes the box's git reaches through the outbox's name: each
    /// outbox id and the remote as the workspace names it (GSB-T090).
    outbox_remotes: Vec<(String, String)>,
    /// The Linux route, served once per run: the self-check and the command
    /// share it, and a second listener on the same socket would fail.
    route: std::sync::OnceLock<Option<Value>>,
    /// The sink's lease on the resident holding this session, kept until the
    /// run ends so the resident and its broker outlive the command.
    lease: Option<crate::managed_resident::HeldLease>,
}

impl Egress {
    /// The session from a resident reply, when the reply turns it on.
    pub(super) fn from_reply(reply: &[u8]) -> Option<Self> {
        let reply: Value = serde_json::from_slice(reply).ok()?;
        if reply.get("status").and_then(Value::as_str) != Some("ok") {
            return None;
        }
        let payload = reply.get("payload")?;
        if payload.get("enabled") != Some(&Value::Bool(true)) {
            return None;
        }
        let port = u16::try_from(payload.get("port")?.as_u64()?)
            .ok()
            .filter(|port| *port != 0)?;
        let proxy_url = payload.get("proxy_url")?.as_str()?;
        let expected = format!("@127.0.0.1:{port}");
        if !proxy_url.starts_with("http://") || !proxy_url.ends_with(&expected) {
            return None;
        }
        let certificate_pem = payload.get("certificate_pem")?.as_str()?;
        if certificate_pem.len() > MAX_CERTIFICATE_BYTES
            || !certificate_pem.starts_with("-----BEGIN CERTIFICATE-----")
        {
            return None;
        }
        Some(Self {
            port,
            proxy_url: Zeroizing::new(proxy_url.to_owned()),
            certificate_pem: certificate_pem.to_owned(),
            pinned_local: payload.get("pinned_local") == Some(&Value::Bool(true)),
            git_ssh_hosts: git_ssh_hosts(payload),
            code_host_token: payload.get("code_host_token") == Some(&Value::Bool(true)),
            registry_tokens: registry_tokens(payload),
            cloud: cloud::from_payload(payload),
            outbox_remotes: outbox_remotes(payload),
            route: std::sync::OnceLock::new(),
            lease: None,
        })
    }

    /// Write the trust files into the box's temporary directory and point
    /// the environment at the broker and at them.
    pub(super) fn apply(
        &self,
        private_tmp: &Path,
        environment: &mut std::collections::BTreeMap<String, String>,
    ) -> std::io::Result<()> {
        let authority = private_tmp.join(AUTHORITY_FILE);
        let bundle = private_tmp.join(BUNDLE_FILE);
        write_box_file(private_tmp, AUTHORITY_FILE, self.certificate_pem.as_bytes())?;
        let mut roots = system_bundle().unwrap_or_default();
        if !roots.is_empty() && !roots.ends_with(b"\n") {
            roots.push(b'\n');
        }
        roots.extend_from_slice(self.certificate_pem.as_bytes());
        write_box_file(private_tmp, BUNDLE_FILE, &roots)?;
        let (authority, bundle) = (text(&authority)?, text(&bundle)?);
        for name in PROXY_VARIABLES {
            environment.insert((*name).to_owned(), self.proxy_url.as_str().to_owned());
        }
        for name in ["NO_PROXY", "no_proxy"] {
            let bypass = if self.pinned_local {
                NO_PROXY_PINNED
            } else {
                NO_PROXY
            };
            environment.insert(name.to_owned(), bypass.to_owned());
        }
        for name in BUNDLE_VARIABLES {
            environment.insert((*name).to_owned(), bundle.clone());
        }
        for name in EXTRA_VARIABLES {
            environment.insert((*name).to_owned(), authority.clone());
        }
        for (name, value) in SWITCH_VARIABLES {
            environment.insert((*name).to_owned(), (*value).to_owned());
        }
        if self.code_host_token {
            for name in CODE_HOST_TOKEN_VARIABLES {
                environment.insert((*name).to_owned(), CODE_HOST_PLACEHOLDER.to_owned());
            }
        }
        for key in &self.registry_tokens {
            environment.insert(
                format!("{NPM_CONFIG_PREFIX}{key}{NPM_TOKEN_SUFFIX}"),
                CODE_HOST_PLACEHOLDER.to_owned(),
            );
        }
        if let Some(cloud) = &self.cloud {
            cloud.apply(environment);
        }
        Ok(())
    }

    /// The box's own Git configuration. An SSH remote of a pinned code host
    /// becomes the host's HTTPS remote, which reaches the broker and, when
    /// one is lent, the person's credential. The box holds no key and has no
    /// SSH route of its own. A repository on this machine becomes the
    /// outbox's name for it, so a push there is staged and classified like
    /// any other.
    pub(super) fn git_config(&self) -> String {
        let mut config = String::new();
        // Git matches a rewrite against the remote's own text, so each
        // spelling the remotes use gets its own prefixes, all leading to the
        // canonical HTTPS host the broker pins and lends for.
        for spelling in &self.git_ssh_hosts {
            let host = spelling.to_ascii_lowercase();
            config.push_str(&format!(
                "[url \"https://{host}/\"]\n\tinsteadOf = git@{spelling}:\n"
            ));
            // Every URL spelling the resident takes as this host's SSH
            // remote, so none of them is left on a transport with no route.
            for scheme in SSH_SCHEMES {
                for port in ["", ":22"] {
                    config.push_str(&format!("\tinsteadOf = {scheme}://git@{spelling}{port}/\n"));
                }
            }
        }
        for (id, remote) in &self.outbox_remotes {
            config.push_str(&format!(
                "[url \"https://{}/{id}.git\"]\n\tinsteadOf = \"{remote}\"\n",
                guard_egress_broker::OUTBOX_HOST
            ));
        }
        config
    }

    /// This run's Linux route to the broker, served on first use.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn linux_route(&self, private_root: &Path) -> Option<Value> {
        self.route
            .get_or_init(|| linux_route(private_root, self.port))
            .clone()
    }
}

/// The reply's SSH remote hosts. Only plain DNS names are taken, since each
/// is written into the box's Git configuration; anything else is dropped.
fn git_ssh_hosts(payload: &Value) -> Vec<String> {
    let Some(hosts) = payload.get("git_ssh_hosts").and_then(Value::as_array) else {
        return Vec::new();
    };
    hosts
        .iter()
        .filter_map(Value::as_str)
        .filter(|host| {
            crate::guard_store_egress_credentials::plain_host_name(&host.to_ascii_lowercase())
        })
        .take(MAX_GIT_SSH_HOSTS)
        .map(str::to_owned)
        .collect()
}

/// The reply's local outbox remotes. The id must be the outbox's own form
/// and the remote one a quoted Git value can carry as is; anything else is
/// dropped, and a push to it fails in the box as it did before.
fn outbox_remotes(payload: &Value) -> Vec<(String, String)> {
    let Some(remotes) = payload.get("outbox_remotes").and_then(Value::as_array) else {
        return Vec::new();
    };
    remotes
        .iter()
        .filter_map(|remote| {
            let id = remote.get("id")?.as_str()?;
            let url = remote.get("url")?.as_str()?;
            let id_ok =
                id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            let url_ok = (url.starts_with('/') || url.starts_with("file:///"))
                && crate::guard_store_egress_outbox::local_text(url);
            (id_ok && url_ok).then(|| (id.to_owned(), url.to_owned()))
        })
        .take(MAX_OUTBOX_REMOTES)
        .collect()
}

/// The reply's npm registry keys, each `//host/path/` with a plain host and
/// a path of printable characters other than `=`, since each becomes part
/// of a variable name; anything else is dropped.
fn registry_tokens(payload: &Value) -> Vec<String> {
    let Some(keys) = payload.get("registry_tokens").and_then(Value::as_array) else {
        return Vec::new();
    };
    keys.iter()
        .filter_map(Value::as_str)
        .filter(|key| {
            let Some((host, path)) = key.strip_prefix("//").and_then(|rest| rest.split_once('/'))
            else {
                return false;
            };
            crate::guard_store_egress_credentials::plain_host_name(host)
                && (path.is_empty() || path.ends_with('/'))
                && path.bytes().all(|b| b.is_ascii_graphic() && b != b'=')
        })
        .take(MAX_REGISTRY_TOKENS)
        .map(str::to_owned)
        .collect()
}

/// Write the box's own Git configuration into its private root, which the
/// box can write: never through a link the box left there.
pub(super) fn write_git_config(
    private_root: &Path,
    egress: Option<&Egress>,
) -> std::io::Result<()> {
    let config = egress.map(Egress::git_config).unwrap_or_default();
    write_box_file(private_root, "gitconfig", config.as_bytes())
}

/// Write `bytes` as a new file `name` in `directory`, a directory the box can
/// write to. The host writes it, so it must never follow a link the box left
/// there: the directory is opened without following a link, anything
/// already at `name` is removed, and the file is created new, again without
/// following a link. A run whose directory was swapped for a link fails.
pub(super) fn write_box_file(directory: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    use nix::fcntl::{open, openat, OFlag};
    use nix::sys::stat::Mode;
    use nix::unistd::{unlinkat, UnlinkatFlags};
    use std::io::Write;
    let directory = open(
        directory,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    match unlinkat(&directory, name, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(nix::errno::Errno::ENOENT) => {}
        Err(error) => return Err(error.into()),
    }
    let file = openat(
        &directory,
        name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )?;
    let mut file = std::fs::File::from(file);
    file.write_all(bytes)?;
    file.flush()
}

fn text(path: &Path) -> std::io::Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))
}

/// The host's public roots, when one of the usual bundles is readable.
fn system_bundle() -> Option<Vec<u8>> {
    SYSTEM_BUNDLES.iter().find_map(|path| {
        let file = std::fs::File::open(path).ok()?;
        if file.metadata().ok()?.len() > MAX_SYSTEM_BUNDLE_BYTES {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(MAX_SYSTEM_BUNDLE_BYTES)
            .read_to_end(&mut bytes)
            .ok()?;
        Some(bytes)
    })
}

/// The Linux box's route to the broker: the sink relays a socket in the
/// box's private directory to the broker's port, and the box runs its
/// command under the runtime's in-box relay. `None` when the socket cannot
/// be served; the box then has no route at all.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn linux_route(private_root: &Path, port: u16) -> Option<Value> {
    use crate::contained_egress_forward::{serve_host, SOCKET_NAME};
    let socket = private_root.join(SOCKET_NAME);
    // A Unix socket path is bounded by `sockaddr_un`.
    if socket.as_os_str().len() >= 104 {
        return None;
    }
    let forwarder = std::env::current_exe().ok()?.canonicalize().ok()?;
    serve_host(&socket, port).ok()?;
    Some(json!({
        "port": port,
        "socket": socket.to_str()?,
        "forwarder": forwarder.to_str()?,
    }))
}

/// The session for this run, or `None` for no network.
pub(super) fn open(
    arguments: &Arguments,
    payload: &Map<String, Value>,
    workspace: &str,
) -> Option<Egress> {
    // The resident reads the gate again; this read only saves the round trip.
    guard_egress_broker::gate::enabled(&arguments.guard_home, &arguments.harness)?;
    let body = request(arguments, payload, workspace)?;
    let state_base = arguments.guard_home.join(STATE_DIRECTORY);
    let started = Instant::now();
    // Taken first, so a resident found below cannot stop while it answers.
    let lease = crate::managed_resident::HeldLease::acquire(&state_base).ok();
    connect(
        lease,
        || {
            crate::codex_hook_bridge_direct_resident::send_to_live_resident(
                &state_base,
                &body,
                started + Duration::from_millis(SESSION_BUDGET_MS),
            )
        },
        |lease| {
            let budget = Duration::from_millis(COLD_SESSION_BUDGET_MS);
            lease
                .request(&body, budget.saturating_sub(started.elapsed()))
                .ok()
        },
    )
}

/// The session from a running resident, or through the sink's lease, which
/// starts one, when none answers. The session keeps the lease. With no lease
/// there is no session, not even from a running resident: without the
/// sink's lease the resident and its broker could exit mid-command.
pub(super) fn connect(
    lease: Option<crate::managed_resident::HeldLease>,
    live: impl FnOnce() -> Option<Vec<u8>>,
    cold: impl FnOnce(&crate::managed_resident::HeldLease) -> Option<Vec<u8>>,
) -> Option<Egress> {
    let lease = lease?;
    let reply = live().or_else(|| cold(&lease))?;
    let mut egress = Egress::from_reply(&reply)?;
    egress.lease = Some(lease);
    Some(egress)
}

/// The resident request for this run's session.
pub(super) fn request(
    arguments: &Arguments,
    payload: &Map<String, Value>,
    workspace: &str,
) -> Option<Vec<u8>> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).ok()?;
    let guard_home = arguments.guard_home.to_str()?;
    let store_path = Path::new(guard_home).join(STORE_FILE_NAME);
    // A run with no session of its own gets no network: an empty name
    // would put it in the broker session every unnamed run shares.
    let session = payload
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|session| !session.is_empty())?;
    serde_json::to_vec(&json!({
        "operation": "guard_store",
        "deadline_budget_ms": SESSION_BUDGET_MS,
        "request": {
            "schema": guard_contracts::GUARD_STORE_REQUEST_SCHEMA,
            "request_id": hex::encode(id),
            "store_path": store_path.to_str()?,
            "guard_home": guard_home,
            "method": METHOD,
            "source": SOURCE,
            "busy_timeout_ms": SESSION_BUDGET_MS,
            "args": {
                "harness": arguments.harness,
                "session": session,
                "workspace": workspace,
                "home": arguments.home.to_str()?,
            },
        },
    }))
    .ok()
}

#[path = "contained_workspace_sink_egress_cloud.rs"]
mod cloud;

#[cfg(test)]
#[path = "contained_workspace_sink_egress_tests.rs"]
mod tests;
