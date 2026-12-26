//! The broker listener (GSB-T065).
//!
//! One loopback listener serves every session. Each connection is one proxy
//! request: a `CONNECT` or a plain-HTTP request in absolute form. The number
//! of live connections is capped; past the cap the broker answers `503` and
//! closes. Connections that have not named a session yet, and each session's
//! own connections, have smaller caps inside it, so one client cannot hold
//! every place. Every read and write has a deadline, the request head has an
//! overall one, and every buffer is fixed.

use std::collections::{BTreeSet, HashMap};
use std::io::{self, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::audit::{self, Audit};
use crate::authority::Authority;
use crate::host::{Destination, Host};
use crate::limits::{Deadline, Slot};
pub use crate::policy::refusal_text;
use crate::policy::{self, Refusal, Route};
use crate::request::{read_head, Head};
use crate::request_clock;
use crate::resolve::Resolve;
use crate::session::{presented_key, Session};
use crate::splice::splice;
use crate::terminate;

#[derive(Clone, Debug)]
pub struct Config {
    pub max_connections: usize,
    /// Connections still sending their request head, before they name a
    /// session. Kept below `max_connections` so they cannot fill it.
    pub max_unidentified: usize,
    /// Connections one session may hold at once.
    pub max_per_session: usize,
    /// How long a client has to send its whole request head.
    pub head_deadline: Duration,
    /// How long a connection may sit with no bytes in either direction.
    pub idle: Duration,
    pub connect_timeout: Duration,
    /// The most response bytes a web-read request may return to the box.
    pub max_web_read_response: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_connections: 64,
            max_unidentified: 16,
            max_per_session: 16,
            head_deadline: Duration::from_secs(10),
            idle: Duration::from_secs(120),
            connect_timeout: Duration::from_secs(10),
            max_web_read_response: 64 * 1024 * 1024,
        }
    }
}

pub(crate) struct Shared {
    pub(crate) config: Config,
    sessions: RwLock<HashMap<[u8; 32], Arc<Session>>>,
    pub(crate) authority: Arc<Authority>,
    pub(crate) resolver: Arc<dyn Resolve>,
    pub(crate) audit: Arc<dyn Audit>,
    pub(crate) upstream_tls: Arc<rustls::ClientConfig>,
    active: AtomicUsize,
    unidentified: AtomicUsize,
    port: u16,
    /// Guard's local ports as they are now, asked on every local route.
    live_reserved: RwLock<Option<Reserved>>,
}

/// Guard's local ports as they are at the moment of asking. A daemon can
/// move to another port while a session lives; the session's own reserved
/// ports are a snapshot from when it opened.
pub type Reserved = Arc<dyn Fn() -> BTreeSet<u16> + Send + Sync>;

pub struct Broker {
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

/// The pieces a broker is built from. `upstream_tls` verifies the real
/// hosts the broker connects to when it terminates TLS.
pub struct Parts {
    pub config: Config,
    pub authority: Arc<Authority>,
    pub resolver: Arc<dyn Resolve>,
    pub audit: Arc<dyn Audit>,
    pub upstream_tls: Arc<rustls::ClientConfig>,
}

impl Broker {
    /// Bind a loopback port and start accepting.
    pub fn start(parts: Parts) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let shared = Arc::new(Shared {
            config: parts.config,
            sessions: RwLock::new(HashMap::new()),
            authority: parts.authority,
            resolver: parts.resolver,
            audit: parts.audit,
            upstream_tls: parts.upstream_tls,
            active: AtomicUsize::new(0),
            unidentified: AtomicUsize::new(0),
            port,
            live_reserved: RwLock::new(None),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let accept = {
            let shared = shared.clone();
            let stop = stop.clone();
            thread::Builder::new()
                .name("guard-broker-accept".to_owned())
                .spawn(move || accept_loop(listener, shared, stop))?
        };
        Ok(Broker {
            shared,
            stop,
            accept: Some(accept),
        })
    }

    pub fn port(&self) -> u16 {
        self.shared.port
    }

    /// Ask `ports` for Guard's local ports on every route to a local
    /// destination, in every session, whenever it was opened: one of them is
    /// refused even if the session pinned it.
    pub fn reserve_live(&self, ports: Reserved) {
        if let Ok(mut slot) = self.shared.live_reserved.write() {
            *slot = Some(ports);
        }
    }

    /// Register a session. The broker's own port is added to the session's
    /// reserved ports so a box cannot loop a request back through it.
    pub fn open(&self, mut session: Session) -> Arc<Session> {
        session.context.reserved_ports.insert(self.shared.port);
        let session = Arc::new(session);
        if let Ok(mut sessions) = self.shared.sessions.write() {
            sessions.insert(session.key(), session.clone());
        }
        session
    }

    /// Forget a session. Connections it already opened run to their end.
    pub fn close(&self, session: &Session) {
        if let Ok(mut sessions) = self.shared.sessions.write() {
            sessions.remove(&session.key());
        }
    }

    pub fn active_connections(&self) -> usize {
        self.shared.active.load(Ordering::SeqCst)
    }

    /// Connections holding a place in the unidentified pool: accepted, and
    /// not yet past their request head.
    pub fn unidentified_connections(&self) -> usize {
        self.shared.unidentified.load(Ordering::SeqCst)
    }

    /// Replay a push the session's outbox holds, when a saved answer or
    /// grant covers it, and keep the remote's answer for the box's retry.
    /// `None` when nothing is held under `digest`, or nothing covers it.
    pub fn complete(&self, session: &Session, digest: &str) -> Option<crate::outbox::Replayed> {
        self.completer().complete(session, digest)
    }

    /// What replays held pushes, kept apart from the broker so a replay
    /// runs without the lock its owner keeps the broker under.
    pub fn completer(&self) -> Completer {
        Completer {
            shared: self.shared.clone(),
        }
    }
}

/// Replays the pushes a session's outbox holds. See [`Broker::complete`].
#[derive(Clone)]
pub struct Completer {
    shared: Arc<Shared>,
}

impl Completer {
    pub fn complete(&self, session: &Session, digest: &str) -> Option<crate::outbox::Replayed> {
        let outbox = session.context.outbox.as_deref()?;
        let transport = crate::outbox_remote::Transport {
            shared: &self.shared,
            session,
            program: outbox.git(),
        };
        let crate::outbox::Completed::Replayed {
            class,
            stored,
            sent,
        } = crate::outbox::complete(outbox, &transport, digest, true)
        else {
            return None;
        };
        let mut event = audit::event(&session.id, &Route::Outbox, None, 0, 0);
        event.effect = Some(class.id());
        self.shared.audit.record(&session.stamped(event));
        Some(crate::outbox::Replayed {
            status: stored.status,
            sent,
        })
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocking accept so the loop sees the flag. A wake that
        // reached the listener queues a connection accept returns, so the
        // join is bounded. One that failed, as when no socket can be made,
        // leaves the loop blocked: it is left to see the flag on the next
        // connection rather than joined, so teardown never hangs.
        let woken = TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, self.shared.port)),
            Duration::from_millis(200),
        )
        .is_ok();
        if let Some(accept) = self.accept.take() {
            if woken {
                let _ = accept.join();
            }
        }
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<Shared>, stop: Arc<AtomicBool>) {
    for stream in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let Ok(mut stream) = stream else { continue };
        let admitted = shared
            .active
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |active| {
                (active < shared.config.max_connections).then_some(active + 1)
            })
            .is_ok();
        if !admitted {
            busy(&mut stream, &shared, "", None);
            continue;
        }
        let worker_shared = shared.clone();
        let spawned = thread::Builder::new()
            .name("guard-broker-conn".to_owned())
            .spawn(move || {
                serve(stream, &worker_shared);
                worker_shared.active.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            // The connection closes unserved; it still leaves one record.
            shared
                .audit
                .record(&audit::refusal_event("", Refusal::Busy, None));
            shared.active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Serve one connection. Every way out records one audit event; a
/// connection refused before it named its session records an anonymous one,
/// and nothing it sent.
fn serve(mut stream: TcpStream, shared: &Shared) {
    let anonymous = |refusal| {
        shared
            .audit
            .record(&audit::refusal_event("", refusal, None));
    };
    let idle = Some(shared.config.idle);
    if stream.set_read_timeout(idle).is_err() || stream.set_write_timeout(idle).is_err() {
        anonymous(Refusal::Busy);
        return;
    }
    // A connection that has not named its session yet holds a place in a
    // smaller pool, and must send its whole head before the deadline.
    let Some(unidentified) = Slot::take(&shared.unidentified, shared.config.max_unidentified)
    else {
        busy(&mut stream, shared, "", None);
        return;
    };
    // One admission deadline from the moment the slot is held: waiting for
    // the first byte spends it, and the sign-in or head that follows has
    // only what is left.
    let admitted = std::time::Instant::now() + shared.config.head_deadline;
    let left = || admitted.saturating_duration_since(std::time::Instant::now());
    // The first byte must come within the idle limit as well as the
    // admission deadline, as it must for any other read.
    match crate::database_lend::opens(&stream, left().min(shared.config.idle)) {
        Some(true) => {
            request_clock::start();
            let mut outcome = crate::database_lend::serve(stream, shared, unidentified, left());
            // A sign-in that never named its session is untimed, like any
            // other unidentified connection.
            let timed = request_clock::finish(outcome.refusal.is_some());
            if !outcome.session.is_empty() {
                outcome.setup_us = timed;
            }
            shared.audit.record(&outcome);
            return;
        }
        Some(false) => {}
        None => {
            let _ = respond(&mut stream, 400, Refusal::BadRequest);
            anonymous(Refusal::BadRequest);
            return;
        }
    }
    let read = read_head(&mut Deadline::new(&stream, left(), shared.config.idle));
    drop(unidentified);
    if stream.set_read_timeout(idle).is_err() {
        anonymous(Refusal::Busy);
        return;
    }
    let (head, rest) = match read {
        Ok(parsed) => parsed,
        Err(refusal) => {
            let _ = respond(&mut stream, 400, refusal);
            anonymous(refusal);
            return;
        }
    };
    request_clock::start();
    let Some(session) = identify(shared, &head) else {
        let _ = respond(&mut stream, 407, Refusal::ProxyIdentity);
        anonymous(Refusal::ProxyIdentity);
        return;
    };
    let Some(_held) = Slot::take(&session.connections, shared.config.max_per_session) else {
        busy(
            &mut stream,
            shared,
            &session.id,
            request_clock::finish(true),
        );
        return;
    };
    // A lent value is refused wherever it appears in what the broker reads:
    // a `CONNECT` authority, a plain request's target or any header.
    if session.context.credentials.known().found_in_head(&head) {
        let _ = respond(&mut stream, 403, Refusal::KnownSecret);
        let mut event = audit::refusal_event(&session.id, Refusal::KnownSecret, None);
        event.setup_us = request_clock::finish(true);
        shared.audit.record(&session.stamped(event));
        return;
    }
    let mut outcome = if head.method == "CONNECT" {
        connect(stream, shared, &session, &head, rest)
    } else if head.target.starts_with('/') {
        // Origin form: the box's container client, sent here as its engine.
        crate::container_lend::serve(stream, shared, &session, &head, rest)
    } else {
        terminate::plain(stream, shared, &session, &head, rest)
    };
    outcome.setup_us = request_clock::finish(outcome.refusal.is_some());
    shared.audit.record(&session.stamped(outcome));
}

/// Answer `503` and close: the broker, the unidentified pool or the
/// session's own share is full.
fn busy(stream: &mut TcpStream, shared: &Shared, session: &str, setup_us: Option<u64>) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let _ = respond(stream, 503, Refusal::Busy);
    let _ = stream.shutdown(Shutdown::Both);
    let mut event = audit::refusal_event(session, Refusal::Busy, None);
    event.setup_us = setup_us;
    shared.audit.record(&event);
}

/// The session whose token a database client presented as its password.
pub(crate) fn session_by_token(shared: &Shared, token: &[u8]) -> Option<Arc<Session>> {
    if token.len() != 64 {
        return None;
    }
    let key = crate::session::token_key(token);
    shared.sessions.read().ok()?.get(&key).cloned()
}

fn identify(shared: &Shared, head: &Head) -> Option<Arc<Session>> {
    let presented = head.single("proxy-authorization").ok()??;
    let key = presented_key(presented)?;
    shared.sessions.read().ok()?.get(&key).cloned()
}

/// The route for `destination` in `session`, with Guard's local ports asked
/// now: a port Guard took after the session opened is refused all the
/// same. A local destination is refused when the answer cannot be had.
pub(crate) fn route_now(shared: &Shared, session: &Session, destination: &Destination) -> Route {
    if destination.host.is_local() {
        let Ok(slot) = shared.live_reserved.read() else {
            return Route::Deny(Refusal::GuardService);
        };
        if slot
            .as_ref()
            .is_some_and(|ports| ports().contains(&destination.port))
        {
            return Route::Deny(Refusal::GuardService);
        }
    }
    policy::route(&session.context, destination)
}

fn connect(
    mut stream: TcpStream,
    shared: &Shared,
    session: &Session,
    head: &Head,
    rest: Vec<u8>,
) -> audit::Event {
    let Some(destination) = Destination::parse_authority(&head.target) else {
        let _ = respond(&mut stream, 400, Refusal::BadRequest);
        return audit::refusal_event(&session.id, Refusal::BadRequest, None);
    };
    let route = route_now(shared, session, &destination);
    match route {
        Route::Deny(refusal) => {
            let _ = respond(&mut stream, 403, refusal);
            audit::event(&session.id, &route, Some(&destination), 0, 0)
        }
        Route::SelfCheck => {
            let _ = respond(&mut stream, 403, Refusal::UnknownHost);
            audit::refusal_event(&session.id, Refusal::UnknownHost, Some(&destination))
        }
        Route::Tunnel(_) => {
            let upstream = match open_upstream(shared, session, &destination, &route) {
                Ok(upstream) => upstream,
                Err(refusal) => {
                    let _ = respond(&mut stream, 502, refusal);
                    return audit::refusal_event(&session.id, refusal, Some(&destination));
                }
            };
            if stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .is_err()
            {
                return audit::event(&session.id, &route, Some(&destination), 0, 0);
            }
            let mut upstream = upstream;
            if !rest.is_empty() && upstream.write_all(&rest).is_err() {
                return audit::event(&session.id, &route, Some(&destination), 0, 0);
            }
            let through =
                audit::event(&session.id, &route, Some(&destination), 0, 0).through(&upstream);
            let (sent, received) = splice(stream, upstream);
            audit::Event {
                sent: sent + rest.len() as u64,
                received,
                ..through
            }
        }
        Route::WebRead
        | Route::Credential(_)
        | Route::Screened(_)
        | Route::Outbox
        | Route::Registry(_) => terminate::tls(stream, shared, session, &destination, route, rest),
    }
}

/// Connect to a destination the route admitted. A local destination is a
/// pinned development service and is reached on loopback directly; a name
/// is resolved here and refused if it lands on an internal address.
pub(crate) fn open_upstream(
    shared: &Shared,
    session: &Session,
    destination: &Destination,
    route: &Route,
) -> Result<TcpStream, Refusal> {
    // One deadline covers the lookup and every attempt: a name with many
    // unreachable addresses holds its places for one connect timeout, not
    // one per address.
    audit::admit(shared.audit.as_ref(), &session.id, route, destination)?;
    // The broker's own work is done: what follows is the lookup and the
    // connection, which are the network's time (GSR-T059).
    request_clock::ready();
    let deadline = std::time::Instant::now() + shared.config.connect_timeout;
    let addresses: Vec<SocketAddr> = if destination.host.is_local() {
        destination
            .host
            .loopback_addresses()
            .into_iter()
            .map(|address| SocketAddr::new(address, destination.port))
            .collect()
    } else {
        if matches!(
            route,
            Route::WebRead | Route::Registry(crate::pins::PinSource::ProjectRegistry)
        ) {
            // Each lookup of an unknown name spends budget: the name itself
            // is data leaving the box. A registry only the project's files
            // name is held to the same rule.
            let Host::Name(name) = &destination.host else {
                return Err(Refusal::RawAddress);
            };
            session.budget().charge(name.len() as u64 + 16)?;
        }
        shared
            .resolver
            .resolve(&destination.host, destination.port)?
    };
    for address in addresses {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        if let Ok(stream) = TcpStream::connect_timeout(&address, remaining) {
            let idle = Some(shared.config.idle);
            stream
                .set_read_timeout(idle)
                .and_then(|()| stream.set_write_timeout(idle))
                .map_err(|_| Refusal::Upstream)?;
            return Ok(stream);
        }
    }
    Err(Refusal::Upstream)
}

pub(crate) fn respond(stream: &mut impl Write, status: u16, refusal: Refusal) -> io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        407 => "Proxy Authentication Required",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let body = refusal_text(refusal);
    let challenge = if status == 407 {
        "Proxy-Authenticate: Basic realm=\"HOL Guard\"\r\n"
    } else {
        ""
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nX-Guard-Refusal: {}\r\n{challenge}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        refusal.code(),
        body.len()
    )?;
    stream.flush()
}
