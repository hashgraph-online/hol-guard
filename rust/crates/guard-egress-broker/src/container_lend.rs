//! The box's container client, served through the broker (GSB-T223).
//!
//! The box's engine client is pointed at the broker, and names its session
//! in the proxy header every request carries. The broker reads each request
//! whole, decides it ([`crate::container_policy`]) and passes what it allows
//! to the person's engine socket, which the box itself cannot reach. Work on
//! an existing container, volume or network passes only when the engine
//! shows the session's label on it. One request per connection: the box's
//! later bytes reach the engine only after an upgrade the engine accepted,
//! for an attach or an exec the session may make.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::audit::{self, Event};
use crate::container_policy::{decide, Decision, Kind, MAX_BODY, SESSION_LABEL};
use crate::host::{Destination, Host};
use crate::pins::PinSource;
use crate::policy::{Refusal, Route};
use crate::request::Head;
use crate::server::{respond, Shared};
use crate::session::Session;

/// Largest answer the broker reads from the engine for its own checks.
const MAX_CHECK: u64 = 1024 * 1024;

/// The person's container engine, and the host directories a box may mount.
#[derive(Debug)]
pub struct Engine {
    socket: PathBuf,
    roots: Vec<PathBuf>,
}

impl Engine {
    /// An engine reached on `socket` whose boxes may mount `roots` alone.
    /// Each root is used as it resolves; one that does not resolve is
    /// dropped.
    pub fn new(socket: PathBuf, roots: &[PathBuf]) -> Option<Self> {
        if !socket.is_absolute() {
            return None;
        }
        let roots = roots
            .iter()
            .filter_map(|root| root.canonicalize().ok())
            .collect();
        Some(Engine { socket, roots })
    }

    /// The engine socket.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Whether the absolute host `path` lies within a root, as its nearest
    /// existing ancestor resolves. The part of `path` that does not exist yet
    /// has no link in it to follow.
    pub fn inside(&self, path: &str) -> bool {
        let path = Path::new(path);
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        {
            return false;
        }
        let mut missing = Vec::new();
        let mut existing = path;
        while existing.symlink_metadata().is_err() {
            let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else {
                return false;
            };
            missing.push(name.to_owned());
            existing = parent;
        }
        let Ok(mut resolved) = existing.canonicalize() else {
            return false;
        };
        for name in missing.iter().rev() {
            resolved.push(name);
        }
        self.roots.iter().any(|root| resolved.starts_with(root))
    }
}

/// The destination the audit log names for every container request.
fn engine_destination() -> Destination {
    Destination {
        host: Host::Name("container-engine".to_owned()),
        port: 0,
    }
}

/// Serve one origin-form request from the box's container client.
pub(crate) fn serve(
    mut stream: TcpStream,
    shared: &Shared,
    session: &Session,
    head: &Head,
    rest: Vec<u8>,
) -> Event {
    let destination = engine_destination();
    let deny = |stream: &mut TcpStream, status, refusal| {
        let _ = respond(stream, status, refusal);
        audit::refusal_event(&session.id, refusal, Some(&destination))
    };
    let Some(engine) = session.context.credentials.container() else {
        return deny(&mut stream, 400, Refusal::BadRequest);
    };
    if stream
        .set_read_timeout(Some(shared.config.head_deadline))
        .is_err()
    {
        return deny(&mut stream, 400, Refusal::BadRequest);
    }
    let body = match read_body(&mut stream, head, rest) {
        Ok(body) => body,
        Err(refusal) => return deny(&mut stream, 413, refusal),
    };
    if session.context.credentials.known().found_in(&body) {
        return deny(&mut stream, 403, Refusal::KnownSecret);
    }
    let inside = |path: &str| engine.inside(path);
    let decision = decide(&head.method, &head.target, &body, &session.id, &inside);
    let (body, owned) = match decision {
        Decision::Held(class) => return held(&mut stream, session, &destination, class),
        Decision::Pass => (body, Vec::new()),
        Decision::Owned(kind, id) => (body, vec![(kind, id)]),
        Decision::Create { body, owned } => (body, owned),
    };
    for (kind, id) in &owned {
        if !owns(engine, *kind, id, &session.id) {
            return held(&mut stream, session, &destination, "container.not_owned");
        }
    }
    let upgrade = wants_upgrade(head);
    let Ok(mut upstream) = connect(engine) else {
        return deny(&mut stream, 502, Refusal::Upstream);
    };
    let idle = Some(shared.config.idle);
    if stream.set_read_timeout(idle).is_err()
        || upstream.set_read_timeout(idle).is_err()
        || upstream.write_all(&rebuilt(head, &body, upgrade)).is_err()
    {
        return deny(&mut stream, 502, Refusal::Upstream);
    }
    let (sent, received) = relay(stream, upstream, upgrade);
    let route = Route::Credential(PinSource::ContainerEngine);
    audit::event(
        &session.id,
        &route,
        Some(&destination),
        sent + body.len() as u64,
        received,
    )
}

/// Answer a held request the way the engine answers a refusal, so the
/// client shows the message, and record the class it was held for.
fn held(
    stream: &mut TcpStream,
    session: &Session,
    destination: &Destination,
    class: &'static str,
) -> Event {
    let message = serde_json::json!({
        "message": format!("HOL Guard held this container request ({class}). It reaches past the workspace, so it needs your approval."),
    })
    .to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 403 Forbidden\r\nX-Guard-Refusal: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{message}",
        Refusal::HeldEffect.code(),
        message.len(),
    );
    let _ = stream.shutdown(Shutdown::Both);
    let mut event = audit::refusal_event(&session.id, Refusal::HeldEffect, Some(destination));
    event.effect = Some(class);
    event
}

/// The request body, read whole. A chunked body is not lent: the engine
/// client sends configuration with a length, and an upload this size is not
/// one the broker reads.
fn read_body(stream: &mut TcpStream, head: &Head, rest: Vec<u8>) -> Result<Vec<u8>, Refusal> {
    if head.values("transfer-encoding").next().is_some() {
        return Err(Refusal::RequestBody);
    }
    if !head.has_body()? {
        return Ok(Vec::new());
    }
    let length: usize = head
        .single("content-length")?
        .and_then(|text| text.parse().ok())
        .ok_or(Refusal::BadRequest)?;
    if length > MAX_BODY || rest.len() > length {
        return Err(Refusal::RequestBody);
    }
    let mut body = rest;
    let needed = length - body.len();
    let mut more = vec![0u8; needed];
    stream
        .read_exact(&mut more)
        .map_err(|_| Refusal::RequestBody)?;
    body.extend_from_slice(&more);
    Ok(body)
}

/// Whether the client asks to take over the connection, as attach and exec
/// start do.
fn wants_upgrade(head: &Head) -> bool {
    head.values("upgrade").next().is_some()
        && head
            .values("connection")
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

/// The request as the engine gets it: the parsed head rebuilt, proxy and
/// hop-by-hop headers gone, and the body's own length.
fn rebuilt(head: &Head, body: &[u8], upgrade: bool) -> Vec<u8> {
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: docker\r\n",
        head.method, head.target
    );
    for (name, value) in head.forwarded_headers() {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding"
        ) || (upgrade && lower == "connection")
        {
            continue;
        }
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if upgrade {
        out.push_str("Connection: Upgrade\r\nUpgrade: tcp\r\n");
    }
    if !body.is_empty() || matches!(head.method.as_str(), "POST" | "PUT") {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

#[cfg(unix)]
type EngineStream = std::os::unix::net::UnixStream;

#[cfg(unix)]
fn connect(engine: &Engine) -> io::Result<EngineStream> {
    EngineStream::connect(&engine.socket)
}

#[cfg(not(unix))]
type EngineStream = TcpStream;

#[cfg(not(unix))]
fn connect(_engine: &Engine) -> io::Result<EngineStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no engine socket",
    ))
}

/// Pass the engine's answer to the box. After an upgrade the box's bytes
/// reach the engine too, until either side closes.
fn relay(mut stream: TcpStream, mut upstream: EngineStream, upgrade: bool) -> (u64, u64) {
    let mut sent = 0;
    let outbound = if upgrade {
        match (stream.try_clone(), upstream.try_clone()) {
            (Ok(mut from), Ok(mut to)) => Some(std::thread::spawn(move || {
                let copied = io::copy(&mut from, &mut to).unwrap_or(0);
                let _ = to.shutdown(Shutdown::Write);
                copied
            })),
            _ => None,
        }
    } else {
        None
    };
    let received = io::copy(&mut upstream, &mut stream).unwrap_or(0);
    let _ = stream.shutdown(Shutdown::Both);
    let _ = upstream.shutdown(Shutdown::Both);
    if let Some(outbound) = outbound {
        sent = outbound.join().unwrap_or(0);
    }
    (sent, received)
}

/// Ask the engine one plain question: HTTP/1.0, so the answer is neither
/// chunked nor kept alive.
fn ask(engine: &Engine, method: &str, path: &str, body: &[u8]) -> Option<(u16, Vec<u8>)> {
    let mut upstream = connect(engine).ok()?;
    let mut request = format!("{method} {path} HTTP/1.0\r\nHost: docker\r\n");
    if !body.is_empty() {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    upstream.write_all(request.as_bytes()).ok()?;
    upstream.write_all(body).ok()?;
    let mut answer = Vec::new();
    upstream.take(MAX_CHECK).read_to_end(&mut answer).ok()?;
    parse_answer(&answer)
}

/// The status and body of an HTTP/1.0 answer.
fn parse_answer(answer: &[u8]) -> Option<(u16, Vec<u8>)> {
    let end = answer.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&answer[..end]).ok()?;
    let status = head.split(' ').nth(1)?.parse().ok()?;
    Some((status, answer[end + 4..].to_vec()))
}

/// Whether the engine shows the session's label on the named object. A
/// named volume the engine does not hold yet is created with the label.
fn owns(engine: &Engine, kind: Kind, id: &str, session: &str) -> bool {
    let path = match kind {
        Kind::Container => format!("/containers/{id}/json"),
        Kind::Volume => format!("/volumes/{id}"),
        Kind::Network => format!("/networks/{id}"),
    };
    match ask(engine, "GET", &path, b"") {
        Some((200, body)) => labelled(kind, &body, session),
        Some((404, _)) if kind == Kind::Volume => create_volume(engine, id, session),
        _ => false,
    }
}

fn labelled(kind: Kind, body: &[u8], session: &str) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let labels = match kind {
        Kind::Container => value.get("Config").and_then(|config| config.get("Labels")),
        Kind::Volume | Kind::Network => value.get("Labels"),
    };
    labels
        .and_then(|labels| labels.get(SESSION_LABEL))
        .and_then(Value::as_str)
        == Some(session)
}

fn create_volume(engine: &Engine, name: &str, session: &str) -> bool {
    let body = serde_json::json!({"Name": name, "Labels": {SESSION_LABEL: session}}).to_string();
    matches!(
        ask(engine, "POST", "/volumes/create", body.as_bytes()),
        Some((201 | 200, _))
    )
}

#[cfg(test)]
#[path = "container_lend_tests.rs"]
mod tests;
