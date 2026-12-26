//! The outbox's side of a remote (GSB-T090, T092, T095).
//!
//! The outbox talks to a pinned remote in one of two ways. A remote on a
//! code host is reached over HTTPS through the broker's own verified TLS,
//! with the credential the session lends for that host. A remote that is a
//! repository on this machine, outside the workspace, is served by running
//! git's own `upload-pack` and `receive-pack` against it, with its hooks
//! off: the box never reaches the path itself.
//!
//! Every call is one request and one response. The response streams, so a
//! large fetch pack goes to `index-pack` without being held in memory.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

use crate::host::{Destination, Host};
use crate::known_secret::KnownSecrets;
pub(crate) use crate::outbox_http::read_response;
use crate::policy::{self, Refusal, Route};
use crate::server::Shared;
use crate::session::Session;
use crate::terminate;

/// The name the box's git reaches a local remote by. `.invalid` never
/// resolves, so nothing but the broker can answer it.
pub const OUTBOX_HOST: &str = "outbox.hol-guard.invalid";

/// The most a protection answer from the code host may be.
const MAX_API_BODY: u64 = 1024 * 1024;

/// Where a pinned remote lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Remote {
    /// `https://{host}{path}`, `path` without a trailing `.git` or slash.
    Https { host: String, path: String },
    /// A repository on this machine.
    Local { path: PathBuf },
}

/// A remote of the workspace the outbox may push to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedRemote {
    /// The name the box's git reaches a local remote by, under
    /// [`OUTBOX_HOST`]. Lower-case hex.
    pub id: String,
    pub remote: Remote,
}

impl PinnedRemote {
    /// A code-host remote. `path` is normalised the way [`https_path`]
    /// normalises a request path.
    pub fn https(host: &str, path: &str) -> Option<Self> {
        let host = Host::parse(host)?;
        let Host::Name(host) = host else {
            return None;
        };
        let path = https_path(path)?;
        let id = remote_id(&format!("https://{host}{path}"));
        Some(PinnedRemote {
            id,
            remote: Remote::Https { host, path },
        })
    }

    /// A repository on this machine, by absolute path.
    pub fn local(path: &Path) -> Option<Self> {
        let path = &git_path(path);
        if !path.is_absolute() {
            return None;
        }
        let text = path.to_str()?;
        Some(PinnedRemote {
            id: remote_id(&format!("file://{text}")),
            remote: Remote::Local {
                path: path.to_path_buf(),
            },
        })
    }
}

/// `path` as git reads it. Windows spells a resolved path `\\?\C:\...`, which
/// git takes for a server named `?`.
fn git_path(path: &Path) -> PathBuf {
    if !cfg!(windows) {
        return path.to_path_buf();
    }
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    match text.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}").into(),
        None => text.strip_prefix(r"\\?\").unwrap_or(text).into(),
    }
}

fn remote_id(text: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(text.as_bytes())[..16])
}

/// A repository path as the outbox compares it: with no trailing slash or
/// `.git`, and no `.`, `..` or empty segment. Its case is kept: a host may
/// tell `/Org/App` from `/org/app`, and the outbox reaches the repository
/// the remote names, never one that only differs in case.
pub(crate) fn https_path(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('/');
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let plain = trimmed.starts_with('/')
        && trimmed.len() > 1
        && trimmed.len() <= 512
        && trimmed[1..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"?#%\\".contains(&b));
    plain.then(|| trimmed.to_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Service {
    UploadPack,
    ReceivePack,
}

impl Service {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Service::UploadPack => "git-upload-pack",
            Service::ReceivePack => "git-receive-pack",
        }
    }

    fn command(self) -> &'static str {
        match self {
            Service::UploadPack => "upload-pack",
            Service::ReceivePack => "receive-pack",
        }
    }
}

/// One answer from a remote. The body streams.
pub(crate) struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Box<dyn Read>,
}

/// Why a call failed: before the remote could have read any of the
/// request, or after it may have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failed {
    Unsent,
    Sent,
}

impl Response {
    /// The body, up to `max` bytes, unless it carries a value the session
    /// lends: a remote's answer reaches the box only screened.
    pub(crate) fn read_screened(self, max: u64, known: &KnownSecrets) -> Option<Vec<u8>> {
        self.read_all(max).filter(|body| !known.found_in(body))
    }

    /// The body, up to `max` bytes; `None` past it or on a read error.
    pub(crate) fn read_all(mut self, max: u64) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        self.body
            .by_ref()
            .take(max + 1)
            .read_to_end(&mut out)
            .ok()?;
        (out.len() as u64 <= max).then_some(out)
    }
}

/// What the outbox needs to reach a remote.
pub(crate) struct Transport<'a> {
    pub shared: &'a Shared,
    pub session: &'a Session,
    /// The git program for a local remote.
    pub program: &'a Path,
}

impl Transport<'_> {
    /// The ref advertisement for `service`.
    pub(crate) fn advertise(&self, remote: &Remote, service: Service) -> Result<Response, Refusal> {
        match remote {
            Remote::Https { host, path } => {
                self.covered(host, path)?;
                let target = format!("{path}.git/info/refs?service={}", service.name());
                let accept = format!("application/x-{}-advertisement", service.name());
                self.https(host, "GET", &target, &accept, None, &[])
            }
            Remote::Local { path } => {
                local(self.program, path, service, true, Vec::new()).map_err(|_| Refusal::Upstream)
            }
        }
    }

    /// One stateless RPC call with `body` as the request.
    pub(crate) fn call(
        &self,
        remote: &Remote,
        service: Service,
        body: Vec<u8>,
    ) -> Result<Response, Refusal> {
        self.rpc(remote, service, body)
            .map_err(|_| Refusal::Upstream)
    }

    /// Send a push to the remote. A failure says whether the remote may
    /// have read it, which decides whether the push may be sent again.
    pub(crate) fn push(&self, remote: &Remote, body: Vec<u8>) -> Result<Response, Failed> {
        self.rpc(remote, Service::ReceivePack, body)
    }

    fn rpc(&self, remote: &Remote, service: Service, body: Vec<u8>) -> Result<Response, Failed> {
        match remote {
            Remote::Https { host, path } => {
                // A push the outbox sends is routine to a pinned remote or
                // authorized by a person; a read needs the repository lent.
                if service == Service::UploadPack {
                    self.covered(host, path).map_err(|_| Failed::Unsent)?;
                }
                let target = format!("{path}.git/{}", service.name());
                let accept = format!("application/x-{}-result", service.name());
                let kind = format!("application/x-{}-request", service.name());
                self.exchange(host, "POST", &target, &accept, Some(&kind), &body)
            }
            Remote::Local { path } => {
                // A push changes a repository outside the box, so it is
                // recorded before `git` starts, as a network push is.
                if service == Service::ReceivePack {
                    crate::audit::admit_local(self.shared.audit.as_ref(), &self.session.id)
                        .map_err(|_| Failed::Unsent)?;
                }
                local(self.program, path, service, false, body)
            }
        }
    }

    /// Refused unless the session lends its git credential for this
    /// repository, not only for its host: the outbox reads only the
    /// repositories the workspace's remotes name.
    fn covered(&self, host: &str, path: &str) -> Result<(), Refusal> {
        let host = Host::Name(host.to_owned());
        let lent = self.session.context.credentials.lent(&host);
        lent.filter(|lent| lent.covers_repository(path))
            .map(|_| ())
            .ok_or(Refusal::Upstream)
    }

    /// One request to a host the session lends a credential for, with that
    /// credential. A host the session does not lend for is refused.
    pub(crate) fn https(
        &self,
        host: &str,
        method: &str,
        target: &str,
        accept: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<Response, Refusal> {
        self.exchange(host, method, target, accept, content_type, body)
            .map_err(|_| Refusal::Upstream)
    }

    fn exchange(
        &self,
        host: &str,
        method: &str,
        target: &str,
        accept: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<Response, Failed> {
        let destination = Destination {
            host: Host::Name(host.to_owned()),
            port: 443,
        };
        let route = policy::route(&self.session.context, &destination);
        if !matches!(route, Route::Credential(_)) {
            return Err(Failed::Unsent);
        }
        // The outbox sends git and code-host API requests only, so it lends
        // only those families' credentials: a cloud key pair or a cluster
        // token that answers for the host is never sent on its route.
        let lent = self
            .session
            .context
            .credentials
            .lent(&destination.host)
            .filter(|lent| outbox_lends(lent.family()))
            .ok_or(Failed::Unsent)?;
        let authorization = lent.authorization();
        let mut head = zeroize::Zeroizing::new(format!(
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: git/hol-guard-outbox\r\nAccept: {accept}\r\nAuthorization: {}\r\nConnection: close\r\n",
            authorization.as_str()
        ));
        if let Some(kind) = content_type {
            head.push_str(&format!("Content-Type: {kind}\r\n"));
        }
        if method == "POST" {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        if host == crate::code_host::API_HOST {
            head.push_str("X-GitHub-Api-Version: 2022-11-28\r\n");
        }
        head.push_str("\r\n");
        let mut upstream =
            terminate::connect_upstream(self.shared, self.session, &destination, host, &route)
                .map_err(|_| Failed::Unsent)?;
        // From the first byte written, the remote may have read the request.
        upstream
            .tls
            .write_all(head.as_bytes())
            .and_then(|()| upstream.tls.write_all(body))
            .and_then(|()| upstream.tls.flush())
            .map_err(|_| Failed::Sent)?;
        drop(head);
        read_response(Box::new(upstream.tls)).map_err(|_| Failed::Sent)
    }

    /// Whether `branch` is protected on a code-host remote, read from the
    /// host's API with the API credential the session lends. `Some(false)`
    /// when the session lends none: nothing says the branch is protected.
    /// `None` when the API answered but could not be read.
    pub(crate) fn protected(&self, remote: &Remote, branch: &str) -> Option<bool> {
        let Remote::Https { host, path } = remote else {
            return Some(false);
        };
        let api = Host::Name(crate::code_host::API_HOST.to_owned());
        if host != crate::code_host::GIT_HOST || !self.session.context.credentials.lends_for(&api) {
            return Some(false);
        }
        let repository = path.strip_prefix('/')?;
        let branch = encode_path(branch);
        let accept = "application/vnd.github+json";
        let rules = self
            .https(
                crate::code_host::API_HOST,
                "GET",
                &format!("/repos/{repository}/rules/branches/{branch}"),
                accept,
                None,
                &[],
            )
            .ok()?;
        match rules.status {
            200 => {
                let body = rules.read_all(MAX_API_BODY)?;
                let value: serde_json::Value = serde_json::from_slice(&body).ok()?;
                if !value.as_array()?.is_empty() {
                    return Some(true);
                }
            }
            404 => {}
            _ => return None,
        }
        let branches = self
            .https(
                crate::code_host::API_HOST,
                "GET",
                &format!("/repos/{repository}/branches/{branch}"),
                accept,
                None,
                &[],
            )
            .ok()?;
        match branches.status {
            200 => {
                let body = branches.read_all(MAX_API_BODY)?;
                let value: serde_json::Value = serde_json::from_slice(&body).ok()?;
                value.get("protected")?.as_bool()
            }
            // A branch the remote does not have yet has no protection of
            // its own; a ruleset that covers it answered above.
            404 => Some(false),
            _ => None,
        }
    }
}

/// Percent-encode a branch name for a URL path, keeping `/`.
fn encode_path(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Run `git <service> --stateless-rpc` against a local repository with its
/// hooks off. `body` goes to its input from a thread, so a large request
/// and a large answer cannot wait on each other.
fn local(
    program: &Path,
    path: &Path,
    service: Service,
    advertise: bool,
    body: Vec<u8>,
) -> Result<Response, Failed> {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("LC_ALL", "C")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
        ])
        .arg(service.command())
        .arg("--stateless-rpc");
    if let Some(home) = std::env::var_os("HOME") {
        command.env("HOME", home);
    }
    if advertise {
        command.arg("--advertise-refs");
    }
    command
        .arg(path)
        .stdin(if advertise {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| Failed::Unsent)?;
    if let Some(mut stdin) = child.stdin.take() {
        std::thread::Builder::new()
            .name("guard-outbox-input".to_owned())
            .spawn(move || {
                let _ = stdin.write_all(&body);
            })
            .map_err(|_| Failed::Sent)?;
    }
    let stdout = child.stdout.take().ok_or(Failed::Sent)?;
    let content_type = if advertise {
        format!("application/x-{}-advertisement", service.name())
    } else {
        format!("application/x-{}-result", service.name())
    };
    Ok(Response {
        status: 200,
        content_type: Some(content_type),
        body: Box::new(ChildOutput { child, stdout }),
    })
}

/// A child's output. Dropping it ends the child.
struct ChildOutput {
    child: Child,
    stdout: ChildStdout,
}

impl Read for ChildOutput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.stdout.read(buf)?;
        if read == 0 && !buf.is_empty() {
            // A child that failed says so only in its exit status.
            let status = self.child.wait()?;
            if !status.success() {
                return Err(io::Error::other("git exited with a failure"));
            }
        }
        Ok(read)
    }
}

impl Drop for ChildOutput {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Whether the outbox may send a credential of `family`.
fn outbox_lends(family: guard_contracts::CredentialFamilyV1) -> bool {
    use guard_contracts::CredentialFamilyV1 as Family;
    matches!(family, Family::GitHttps | Family::CodeHostApi)
}

#[cfg(test)]
#[path = "outbox_remote_tests.rs"]
mod tests;
