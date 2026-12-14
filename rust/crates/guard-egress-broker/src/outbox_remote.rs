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

fn remote_id(text: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(text.as_bytes())[..16])
}

/// A repository path as the outbox compares it: lower-case, with no
/// trailing slash or `.git`, and no `.`, `..` or empty segment.
pub(crate) fn https_path(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches('/');
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let lower = trimmed.to_ascii_lowercase();
    let plain = lower.starts_with('/')
        && lower.len() > 1
        && lower.len() <= 512
        && lower[1..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && lower
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"?#%\\".contains(&b));
    plain.then_some(lower)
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

impl Response {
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
                let target = format!("{path}.git/info/refs?service={}", service.name());
                let accept = format!("application/x-{}-advertisement", service.name());
                self.https(host, "GET", &target, &accept, None, &[])
            }
            Remote::Local { path } => local(self.program, path, service, true, Vec::new()),
        }
    }

    /// One stateless RPC call with `body` as the request.
    pub(crate) fn call(
        &self,
        remote: &Remote,
        service: Service,
        body: Vec<u8>,
    ) -> Result<Response, Refusal> {
        match remote {
            Remote::Https { host, path } => {
                let target = format!("{path}.git/{}", service.name());
                let accept = format!("application/x-{}-result", service.name());
                let kind = format!("application/x-{}-request", service.name());
                self.https(host, "POST", &target, &accept, Some(&kind), &body)
            }
            Remote::Local { path } => local(self.program, path, service, false, body),
        }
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
        let destination = Destination {
            host: Host::Name(host.to_owned()),
            port: 443,
        };
        let route = policy::route(&self.session.context, &destination);
        if !matches!(route, Route::Credential(_)) {
            return Err(Refusal::Upstream);
        }
        let lent = self
            .session
            .context
            .credentials
            .lent(&destination.host)
            .ok_or(Refusal::Upstream)?;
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
            terminate::connect_upstream(self.shared, self.session, &destination, host, &route)?;
        upstream
            .tls
            .write_all(head.as_bytes())
            .and_then(|()| upstream.tls.write_all(body))
            .and_then(|()| upstream.tls.flush())
            .map_err(|_| Refusal::Upstream)?;
        drop(head);
        read_response(Box::new(upstream.tls))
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
) -> Result<Response, Refusal> {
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
    let mut child = command.spawn().map_err(|_| Refusal::Upstream)?;
    if let Some(mut stdin) = child.stdin.take() {
        std::thread::Builder::new()
            .name("guard-outbox-input".to_owned())
            .spawn(move || {
                let _ = stdin.write_all(&body);
            })
            .map_err(|_| Refusal::Upstream)?;
    }
    let stdout = child.stdout.take().ok_or(Refusal::Upstream)?;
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

#[cfg(test)]
#[path = "outbox_remote_tests.rs"]
mod tests;
