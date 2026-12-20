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
use std::sync::Arc;
use std::time::Duration;

use crate::audit::{self, Event};
use crate::container_owner::{inspect, owns_all};
use crate::container_policy::{decide, mounts_inside, split_target, Decision, Kind, MAX_BODY};
use crate::database_relay::{carry, Activity};
use crate::host::{Destination, Host};
use crate::limits::Deadline;
use crate::pins::PinSource;
use crate::policy::{Refusal, Route};
use crate::request::Head;
use crate::server::{respond, Shared};
use crate::session::Session;

/// Largest engine answer head the broker reads before an upgrade.
const MAX_ANSWER_HEAD: usize = 64 * 1024;

/// The person's container engine, and the host directories a box may mount.
#[derive(Debug)]
pub struct Engine {
    socket: PathBuf,
    roots: Vec<PathBuf>,
}

impl Engine {
    /// An engine reached on `socket` whose boxes may mount `roots` alone.
    /// Each root is kept as given and as it resolves; one that does not
    /// resolve is dropped.
    pub fn new(socket: PathBuf, roots: &[PathBuf]) -> Option<Self> {
        if !socket.is_absolute() {
            return None;
        }
        let mut spellings = Vec::new();
        for root in roots {
            let Ok(resolved) = root.canonicalize() else {
                continue;
            };
            if root.is_absolute() && *root != resolved {
                spellings.push(root.clone());
            }
            spellings.push(resolved);
        }
        Some(Engine {
            socket,
            roots: spellings,
        })
    }

    /// The engine socket.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Whether the absolute host `path` names a root itself. The engine
    /// resolves a bind source again when it mounts it, after the broker
    /// checked it, and the box can write everything below a root: it could
    /// swap any directory there for a link to the host in between. Nothing
    /// in the box can replace a root, so only a root is mounted unasked.
    pub fn inside(&self, path: &str) -> bool {
        let path = Path::new(path);
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        {
            return false;
        }
        self.roots.iter().any(|root| path == root)
            && path.symlink_metadata().is_ok_and(|meta| meta.is_dir())
    }
}

/// Whether the engine may reach the registry `host` for the session: the
/// default registry, or a host the session already pins.
fn registry_lent(session: &Session, host: &str) -> bool {
    crate::container_policy::default_registry(host)
        || Host::parse(host).is_some_and(|host| session.context.pins.source(&host).is_some())
}

/// The destination the audit log names for every container request.
fn engine_destination() -> Destination {
    Destination {
        host: Host::Name("container-engine".to_owned()),
        port: 0,
    }
}

/// A refusal on the engine route. The engine is a fixed name the broker
/// lends, not a host the box chose, so the log names it as is.
fn engine_refusal(session: &Session, refusal: Refusal, destination: &Destination) -> Event {
    let mut event = audit::refusal_event(&session.id, refusal, Some(destination));
    event.host = destination.host.to_string();
    event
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
        engine_refusal(session, refusal, &destination)
    };
    let Some(engine) = session.context.credentials.container() else {
        return deny(&mut stream, 400, Refusal::BadRequest);
    };
    // The whole body shares one deadline, so a box that trickles it in
    // cannot hold the session's place past it.
    let read = crate::request_clock::waiting(|| {
        read_body(
            &mut Deadline::new(&stream, shared.config.head_deadline, shared.config.idle),
            head,
            rest,
        )
    });
    let body = match read {
        Ok(body) => body,
        Err(refusal) => return deny(&mut stream, 413, refusal),
    };
    if session.context.credentials.known().found_in(&body) {
        return deny(&mut stream, 403, Refusal::KnownSecret);
    }
    // The opening record comes before the engine sees anything, an ownership
    // check included: a crossing that cannot be recorded does not happen.
    if let Err(refusal) = audit::admit(
        shared.audit.as_ref(),
        &session.id,
        &Route::Credential(PinSource::ContainerEngine),
        &destination,
    ) {
        return deny(&mut stream, 502, refusal);
    }
    let inside = |path: &str| engine.inside(path);
    let decision = decide(&head.method, &head.target, &body, &session.id, &inside);
    // Only a container create may make the named volumes it mounts.
    let creates = matches!(decision, Decision::Create { .. });
    let (body, owned) = match decision {
        Decision::Held(class) => return held(&mut stream, session, &destination, class),
        Decision::Pass => (body, Vec::new()),
        Decision::Owned(kind, id) => (body, vec![(kind, id)]),
        Decision::Registry(host) if registry_lent(session, &host) => (body, Vec::new()),
        Decision::Registry(_) => {
            return held(
                &mut stream,
                session,
                &destination,
                "container.image_registry",
            )
        }
        Decision::Create { body, owned } => (body, owned),
        Decision::Start(id) => match inspect(engine, Kind::Container, &id, &session.id) {
            Some(container) if mounts_inside(&container, &inside) => (body, Vec::new()),
            Some(_) => return held(&mut stream, session, &destination, "container.mount"),
            None => return held(&mut stream, session, &destination, "container.not_owned"),
        },
    };
    if !owns_all(engine, &owned, &session.id, creates) {
        return held(&mut stream, session, &destination, "container.not_owned");
    }
    let upgrade = wants_upgrade(head) && upgradable(&head.target);
    // The broker's own checks are done: the engine's answer is not its time.
    crate::request_clock::ready();
    let Ok(mut upstream) = connect(engine) else {
        return deny(&mut stream, 502, Refusal::Upstream);
    };
    let idle = Some(shared.config.idle);
    if stream.set_read_timeout(idle).is_err()
        || upstream.set_read_timeout(idle).is_err()
        || upstream.set_write_timeout(idle).is_err()
        || upstream.write_all(&rebuilt(head, &body, upgrade)).is_err()
    {
        return deny(&mut stream, 502, Refusal::Upstream);
    }
    let (sent, received) = relay(stream, upstream, upgrade, shared.config.idle);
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
        "message": format!("HOL Guard's sandbox does not permit this container request ({class})."),
    })
    .to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 403 Forbidden\r\nX-Guard-Refusal: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{message}",
        Refusal::HeldEffect.code(),
        message.len(),
    );
    let _ = stream.shutdown(Shutdown::Both);
    let mut event = engine_refusal(session, Refusal::HeldEffect, destination);
    event.effect = Some(class);
    event
}

/// The request body, read whole. A chunked body is not lent: the engine
/// client sends configuration with a length, and an upload this size is not
/// one the broker reads.
fn read_body(stream: &mut impl Read, head: &Head, rest: Vec<u8>) -> Result<Vec<u8>, Refusal> {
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

/// Whether the route is one the engine takes over the connection for: an
/// attach, or an exec start. Any other upgrade is sent as a plain request.
fn upgradable(target: &str) -> bool {
    split_target(target).is_some_and(|(path, _)| {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        matches!(
            parts.as_slice(),
            ["containers", _, "attach"] | ["exec", _, "start"]
        )
    })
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
pub(crate) fn connect(engine: &Engine) -> io::Result<EngineStream> {
    EngineStream::connect(&engine.socket)
}

#[cfg(not(unix))]
type EngineStream = TcpStream;

#[cfg(not(unix))]
pub(crate) fn connect(_engine: &Engine) -> io::Result<EngineStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no engine socket",
    ))
}

/// Pass the engine's answer to the box. After an upgrade the engine
/// accepted, the box's bytes reach the engine too, until either side
/// closes; without one, nothing more the box sends reaches the engine.
fn relay(
    mut stream: TcpStream,
    mut upstream: EngineStream,
    upgrade: bool,
    idle: Duration,
) -> (u64, u64) {
    let activity = Arc::new(Activity::new());
    let mut sent = 0;
    let mut received = 0;
    let upgrade = upgrade && {
        let answer = answer_head(&mut upstream);
        received = answer.len() as u64;
        let switched = switching(&answer);
        if stream.write_all(&answer).is_err() {
            false
        } else {
            switched
        }
    };
    let outbound = if upgrade {
        match (stream.try_clone(), upstream.try_clone()) {
            (Ok(mut from), Ok(mut to)) => Some(std::thread::spawn({
                let activity = activity.clone();
                move || {
                    let copied = carry(&mut from, &mut to, &activity, idle);
                    let _ = to.shutdown(Shutdown::Write);
                    copied
                }
            })),
            _ => None,
        }
    } else {
        None
    };
    received += carry(&mut upstream, &mut stream, &activity, idle);
    let _ = stream.shutdown(Shutdown::Both);
    let _ = upstream.shutdown(Shutdown::Both);
    if let Some(outbound) = outbound {
        sent = outbound.join().unwrap_or(0);
    }
    (sent, received)
}

/// The engine's answer up to the end of its head, read a byte at a time so
/// nothing past the head is taken; less when it closes or sends too much.
fn answer_head(upstream: &mut EngineStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while head.len() < MAX_ANSWER_HEAD && !head.ends_with(b"\r\n\r\n") {
        match upstream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    head
}

/// Whether an answer head is a complete `101 Switching Protocols`.
fn switching(head: &[u8]) -> bool {
    head.ends_with(b"\r\n\r\n")
        && std::str::from_utf8(head)
            .ok()
            .and_then(|text| text.split(' ').nth(1))
            == Some("101")
}

#[cfg(test)]
#[path = "container_lend_tests.rs"]
mod tests;
