//! Credentials the resident finds for the egress broker to lend (GSB-T081).
//!
//! Only for a family the broker gate names. For git over HTTPS that is the
//! person's own credential helper, asked through `git credential fill` for
//! each HTTPS remote host of the workspace. The helper runs on the host,
//! never in a box, and never from the workspace: the working directory is
//! the filesystem root, repository discovery is capped there, and the
//! environment is rebuilt from a short list, so a repository's own
//! configuration cannot choose the helper and nothing the agent set in its
//! environment reaches it. Prompts are off, and the run has a deadline.
//!
//! Anything short of a clean answer lends nothing, and the host stays the
//! plain tunnel it was before.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use guard_contracts::CredentialFamilyV1;
use guard_egress_broker::code_host::Scope;
use guard_egress_broker::{Credentials, Host, Lent};
use zeroize::Zeroizing;

const FILL_DEADLINE: Duration = Duration::from_secs(5);
/// How long an answer, or the lack of one, is reused before the helper is
/// asked again. A miss is remembered too, so a host without a credential
/// does not cost every run the deadline.
const CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_OUTPUT: u64 = 64 * 1024;
const MAX_HOSTS: usize = 8;
/// Variables a credential helper may need, passed through from the
/// resident's own environment. Everything else, every `GIT_*` included, is
/// cleared.
const PASSED_ENV: &[&str] = &[
    "PATH",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "LANG",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
];
/// Passed variables that name a directory, dropped when the box can write it.
const PATH_VALUED_ENV: &[&str] = &["TMPDIR", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"];
#[cfg(target_os = "macos")]
const GIT_CANDIDATES: &[&str] = &[
    "/usr/bin/git",
    "/opt/homebrew/bin/git",
    "/usr/local/bin/git",
];
#[cfg(not(target_os = "macos"))]
const GIT_CANDIDATES: &[&str] = &["/usr/bin/git", "/usr/local/bin/git"];

pub(crate) type Answer = Option<(Zeroizing<String>, Zeroizing<String>)>;

static CACHE: OnceLock<Mutex<HashMap<String, (Instant, Answer)>>> = OnceLock::new();

/// The credentials to lend a session for `remotes` and the pinned
/// `registries`, by host.
///
/// Nothing is lent when the home folder lies inside the workspace: the box
/// can write there, so its Git configuration could name the helper and its
/// `.npmrc` could name the token.
pub(crate) fn lend(
    families: &BTreeSet<CredentialFamilyV1>,
    remotes: &[String],
    registries: &[String],
    home: &Path,
    workspace: &Path,
) -> Credentials {
    let lends_git = families.contains(&CredentialFamilyV1::GitHttps);
    let lends_api = families.contains(&CredentialFamilyV1::CodeHostApi);
    let lends_registry = families.contains(&CredentialFamilyV1::PackageRegistry);
    let lends_tool = families.contains(&CredentialFamilyV1::CloudCli)
        || families.contains(&CredentialFamilyV1::ClusterApi)
        || families.contains(&CredentialFamilyV1::RemoteDatabase)
        || families.contains(&CredentialFamilyV1::ContainerEngine);
    if !(lends_git || lends_api || lends_registry || lends_tool) || box_writes_home(home, workspace)
    {
        return Credentials::default();
    }
    let mut lent = BTreeMap::new();
    let mut scope = Scope::default();
    if let Some(git) = (lends_git || lends_api).then(system_git).flatten() {
        if lends_git {
            lend_git(&git, remotes, home, workspace, &mut lent);
        }
        if lends_api {
            scope = crate::guard_store_egress_code_host::scope(remotes);
            crate::guard_store_egress_code_host::lend(
                &git, remotes, home, workspace, &scope, &mut lent,
            );
        }
    }
    if lends_registry {
        crate::guard_store_egress_registry::lend(registries, home, &mut lent);
    }
    let credentials = Credentials::new(lent).with_scope(scope);
    crate::guard_store_egress_cluster::lend_tools(credentials, families, home, workspace)
}

fn lend_git(
    git: &Path,
    remotes: &[String],
    home: &Path,
    workspace: &Path,
    lent: &mut BTreeMap<Host, Lent>,
) {
    let mut hosts = https_hosts(remotes);
    // An SSH remote the box's git reaches over HTTPS needs the same lent
    // credential as an HTTPS remote of the host would.
    for host in ssh_hosts(remotes) {
        if hosts.len() < MAX_HOSTS && !hosts.iter().any(|(seen, _)| *seen == host) {
            hosts.push((host, None));
        }
    }
    for (host, username) in hosts {
        let Some(parsed) = Host::parse(&host) else {
            continue;
        };
        let Some((user, secret)) = cached_fill(git, &host, username.as_deref(), home, workspace)
        else {
            continue;
        };
        if let Some(credential) = Lent::new(
            CredentialFamilyV1::GitHttps,
            user.to_string(),
            secret.to_string(),
        ) {
            // Only the workspace's own repositories on the host get it.
            lent.insert(
                parsed,
                credential.for_repositories(repository_paths(remotes, &host)),
            );
        }
    }
}

/// The distinct hosts of `https://` remotes on the default port, each with
/// the user name its URL names. A remote that embeds a password is skipped:
/// that secret is already in the repository's configuration, and the
/// broker does not lend what it did not find through a helper.
pub(crate) fn https_hosts(remotes: &[String]) -> Vec<(String, Option<String>)> {
    let mut seen = BTreeMap::new();
    for remote in remotes.iter().filter_map(|remote| eligible(remote)) {
        if !remote.ssh {
            seen.entry(remote.host).or_insert(remote.username);
        }
    }
    seen.into_iter().take(MAX_HOSTS).collect()
}

/// A remote the broker may lend a host credential for, read once so the
/// host list and the repository scope can never disagree.
struct Eligible {
    host: String,
    /// The host as the remote writes it. Git matches a URL rewrite against
    /// the remote's own text, so the box's rewrite uses this spelling.
    spelling: String,
    username: Option<String>,
    path: String,
    ssh: bool,
}

/// An `https://` remote on the default port with no embedded password, or a
/// `git`-user SSH remote on the default port. Every other remote is `None`:
/// it names no host the broker lends for, and no repository it lends to.
fn eligible(remote: &str) -> Option<Eligible> {
    let remote = remote.trim();
    if !remote.contains("://") {
        let (authority, path) = remote.split_once(':')?;
        let spelling = authority.strip_prefix("git@")?;
        let host = spelling.to_ascii_lowercase();
        // An absolute path (`git@host:/srv/app.git`) names a place on the
        // SSH host, not a repository the code host serves over HTTPS, and
        // the box's rewrite of `git@host:` would not reach it as written.
        if path.starts_with('/') || !ssh_host(&host) {
            return None;
        }
        let path = format!("/{}", path.trim_start_matches('/'));
        return Some(Eligible {
            host,
            spelling: spelling.to_owned(),
            username: None,
            path,
            ssh: true,
        });
    }
    let url = url::Url::parse(remote).ok()?;
    if url.password().is_some() {
        return None;
    }
    match url.scheme() {
        "https" if url.port().is_none() => {
            let url::Host::Domain(host) = url.host()? else {
                return None;
            };
            Some(Eligible {
                host: host.to_ascii_lowercase(),
                spelling: host.to_owned(),
                username: (!url.username().is_empty()).then(|| url.username().to_owned()),
                path: url.path().to_owned(),
                ssh: false,
            })
        }
        "ssh" | "git+ssh" | "ssh+git"
            if url.username() == "git" && url.port().unwrap_or(22) == 22 =>
        {
            let spelling = url.host_str()?;
            let host = spelling.to_ascii_lowercase();
            // The box rewrites only `scheme://git@spelling/` and the same with
            // `:22`, so a remote written any other way (`:022`, a trailing
            // dot) would keep its SSH transport: it gets no lent credential.
            let written = |port: &str| format!("{}://git@{spelling}{port}/", url.scheme());
            let rewritten = remote.starts_with(&written("")) || remote.starts_with(&written(":22"));
            (rewritten && ssh_host(&host)).then(|| Eligible {
                host,
                spelling: spelling.to_owned(),
                username: None,
                path: url.path().to_owned(),
                ssh: true,
            })
        }
        _ => None,
    }
}

fn ssh_host(host: &str) -> bool {
    plain_host_name(host)
        && matches!(Host::parse(host), Some(name @ Host::Name(_)) if !name.is_local())
}

/// The distinct hosts of SSH remotes the box's git fetches over HTTPS
/// through the broker instead (GSB-T082): `git@host:path` and
/// `ssh://git@host[:22]/path`. Only the `git` user is rewritten: a code host
/// serves a repository at the same path over both transports under it. Any
/// other SSH remote keeps its transport, which has no route out of a box.
pub(crate) fn ssh_hosts(remotes: &[String]) -> Vec<String> {
    let seen: BTreeSet<String> = remotes
        .iter()
        .filter_map(|remote| eligible(remote))
        .filter(|remote| remote.ssh)
        .map(|remote| remote.host)
        .collect();
    seen.into_iter().take(MAX_HOSTS).collect()
}

/// Every spelling the workspace's SSH remotes give the hosts in
/// [`ssh_hosts`], for the box's URL rewrites. Git compares a rewrite with
/// the remote's own text, so `git@Code.Example.Test:` needs a rewrite of its
/// own; the lent credential and the pin still key on the canonical host.
pub(crate) fn ssh_spellings(remotes: &[String]) -> Vec<String> {
    let hosts: BTreeSet<String> = ssh_hosts(remotes).into_iter().collect();
    let seen: BTreeSet<String> = remotes
        .iter()
        .filter_map(|remote| eligible(remote))
        .filter(|remote| remote.ssh && hosts.contains(&remote.host))
        .map(|remote| remote.spelling)
        .collect();
    seen.into_iter().take(MAX_HOSTS * 4).collect()
}

/// The repository paths the workspace's eligible remotes name on `host`:
/// HTTPS remotes on the default port, and the `git`-user SSH remotes the
/// box's git fetches over HTTPS at the same path. A remote the host list
/// skips (another port, another SSH user, an embedded password) adds no
/// path. The broker lends the host's credential to fetches of these
/// repositories only.
pub(crate) fn repository_paths(remotes: &[String], host: &str) -> Vec<String> {
    let paths: BTreeSet<String> = remotes
        .iter()
        .filter_map(|remote| eligible(remote))
        .filter(|remote| remote.host.eq_ignore_ascii_case(host))
        .map(|remote| remote.path)
        .collect();
    paths.into_iter().collect()
}

/// A DNS name of letters, digits, dots and hyphens, which can be written
/// into a Git configuration file as it is.
pub(crate) fn plain_host_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
        })
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
}

fn box_writes_home(home: &Path, workspace: &Path) -> bool {
    let resolve = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    !home.is_absolute() || resolve(home).starts_with(resolve(workspace))
}

pub(crate) fn system_git() -> Option<PathBuf> {
    GIT_CANDIDATES.iter().map(PathBuf::from).find(|path| {
        std::fs::canonicalize(path)
            .and_then(std::fs::metadata)
            .is_ok_and(|meta| meta.is_file() && !writable_by_others(&meta))
    })
}

#[cfg(unix)]
fn writable_by_others(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o022 != 0
}

#[cfg(not(unix))]
fn writable_by_others(_meta: &std::fs::Metadata) -> bool {
    false
}

pub(crate) fn cached_fill(
    git: &Path,
    host: &str,
    username: Option<&str>,
    home: &Path,
    workspace: &Path,
) -> Answer {
    let key = format!(
        "{}\n{}\n{host}\n{}",
        home.display(),
        workspace.display(),
        username.unwrap_or_default()
    );
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let now = Instant::now();
    if let Ok(mut entries) = cache.lock() {
        entries.retain(|_, (at, _)| now.duration_since(*at) < CACHE_TTL);
        if let Some((_, answer)) = entries.get(&key) {
            return answer.clone();
        }
    }
    let answer = fill(git, host, username, home, workspace);
    if let Ok(mut entries) = cache.lock() {
        entries.insert(key, (now, answer.clone()));
    }
    answer
}

/// One `git credential fill`.
pub(crate) fn fill(
    git: &Path,
    host: &str,
    username: Option<&str>,
    home: &Path,
    workspace: &Path,
) -> Answer {
    fill_within(git, host, username, home, workspace, FILL_DEADLINE)
}

/// The value of a passed variable as the helper gets it. A box can write
/// its workspace, so nothing that names a place inside it reaches Git: a
/// configuration directory or temporary directory there is dropped, and so
/// is each search path entry there or given relative to the working
/// directory. Git would otherwise read a configuration, or run a helper,
/// the box planted.
pub(crate) fn forwarded(
    name: &str,
    value: &std::ffi::OsStr,
    workspace: &Path,
) -> Option<std::ffi::OsString> {
    if name == "PATH" {
        let entries: Vec<PathBuf> = std::env::split_paths(value)
            .filter(|entry| !box_writes_home(entry, workspace))
            .collect();
        if entries.is_empty() {
            return None;
        }
        return std::env::join_paths(entries).ok();
    }
    if PATH_VALUED_ENV.contains(&name) && box_writes_home(Path::new(value), workspace) {
        return None;
    }
    Some(value.to_owned())
}

fn fill_within(
    git: &Path,
    host: &str,
    username: Option<&str>,
    home: &Path,
    workspace: &Path,
    limit: Duration,
) -> Answer {
    let mut command = Command::new(git);
    command
        .args(["credential", "fill"])
        .current_dir("/")
        .env_clear()
        .env("HOME", home)
        .env("GIT_CEILING_DIRECTORIES", "/")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "never")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for name in PASSED_ENV {
        let value = std::env::var_os(name).and_then(|value| forwarded(name, &value, workspace));
        if let Some(value) = value {
            command.env(name, value);
        }
    }
    // Its own process group, so a stop also reaches the helpers Git starts.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn().ok()?;
    let mut request = format!("protocol=https\nhost={host}\n");
    if let Some(username) = username {
        request.push_str(&format!("username={username}\n"));
    }
    request.push('\n');
    let written = child
        .stdin
        .take()
        .map(|mut stdin| stdin.write_all(request.as_bytes()))
        .is_some_and(|written| written.is_ok());
    let output = child.stdout.take()?;
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        // One byte past the cap tells a whole answer at the cap from a cut
        // one. A failed or oversized read is no answer.
        let mut text = Zeroizing::new(Vec::new());
        let read = output.take(MAX_OUTPUT + 1).read_to_end(&mut text);
        let whole = read.is_ok() && text.len() as u64 <= MAX_OUTPUT;
        let _ = sender.send(whole.then_some(text));
    });
    let deadline = Instant::now() + limit;
    // The output first, with Git left unreaped: until it is reaped its id,
    // and so its process group's, cannot be reused, so a stop at the
    // deadline reaches only Git and the helpers it started, including one
    // that outlived Git and still holds the output open.
    let text = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(remaining.min(Duration::from_millis(20))) {
            Ok(text) => break text,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) if !remaining.is_zero() => {}
            Err(_) => {
                stop(&mut child);
                return None;
            }
        }
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                stop(&mut child);
                return None;
            }
        }
    };
    if !written || !status.success() {
        return None;
    }
    parse_fill(&text?, host)
}

/// Stop Git and, on Unix, everything in its process group. The group goes
/// first: the unreaped program keeps the group id from being reused.
fn stop(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        use nix::sys::signal::{killpg, Signal};
        use nix::unistd::Pid;
        if let Ok(id) = i32::try_from(child.id()) {
            let _ = killpg(Pid::from_raw(id), Signal::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// The user name and secret of a fill answer that names `host`.
pub(crate) fn parse_fill(text: &[u8], host: &str) -> Answer {
    let text = std::str::from_utf8(text).ok()?;
    let (mut named, mut username, mut password) = (None, None, None);
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "host" => named = Some(value),
            "username" => username = Some(Zeroizing::new(value.to_owned())),
            "password" => password = Some(Zeroizing::new(value.to_owned())),
            _ => {}
        }
    }
    if !named?.eq_ignore_ascii_case(host) {
        return None;
    }
    Some((username?, password?))
}

#[cfg(test)]
#[path = "guard_store_egress_credentials_tests.rs"]
mod tests;
