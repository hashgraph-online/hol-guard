//! Requests the broker reads in the clear (GSB-T071, T072).
//!
//! Two kinds of connection reach here. A `CONNECT` to an unknown host under
//! the web-read rule: the broker answers the box's TLS with a leaf from the
//! box authority, reads one request, applies the rule, and makes the same
//! request upstream over TLS it verifies against the public roots. And a
//! plain-HTTP request in absolute form, which the broker reads directly.
//!
//! One request per connection. The request head is rebuilt from parsed
//! parts, never copied, so a smuggled second request cannot ride along.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConfig, ServerConnection, StreamOwned};

use crate::audit::{self, Event};
use crate::host::{Destination, Host};
use crate::lend;
use crate::policy::{self, Refusal, Route};
use crate::request::{read_head, Head};
use crate::response_frame;
use crate::server::{open_upstream, respond, Shared};
use crate::session::Session;
use crate::splice::{copy_bounded, splice};

const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

/// The box side of a terminated connection.
pub(crate) type BoxTls = StreamOwned<ServerConnection, Prefixed>;

/// The broker's own TLS connection to the destination, and the audit event
/// that names its local port.
pub(crate) struct Upstream {
    pub tls: StreamOwned<ClientConnection, TcpStream>,
    pub through: Event,
}

/// A `CONNECT` the route sends through the broker's own TLS: the web-read
/// rule for an unknown host, or a lent credential for a credential host.
pub(crate) fn tls(
    mut stream: TcpStream,
    shared: &Shared,
    session: &Session,
    destination: &Destination,
    route: Route,
    rest: Vec<u8>,
) -> Event {
    let deny = |refusal| audit::refusal_event(&session.id, refusal, Some(destination));
    let (
        Route::WebRead
        | Route::Credential(_)
        | Route::Screened(_)
        | Route::Outbox
        | Route::Registry(_),
        Host::Name(name),
    ) = (route, &destination.host)
    else {
        let _ = respond(&mut stream, 502, Refusal::Upstream);
        return deny(Refusal::Upstream);
    };
    let Ok(leaf) = shared.authority.leaf(&destination.host) else {
        let _ = respond(&mut stream, 502, Refusal::Upstream);
        return deny(Refusal::Upstream);
    };
    let Ok(config) = server_config(&leaf.chain, leaf.key()) else {
        let _ = respond(&mut stream, 502, Refusal::Upstream);
        return deny(Refusal::Upstream);
    };
    if stream.write_all(ESTABLISHED).is_err() {
        return deny(Refusal::BadRequest);
    }
    let Ok(connection) = ServerConnection::new(config) else {
        return deny(Refusal::Upstream);
    };
    let mut box_tls = StreamOwned::new(connection, Prefixed::new(rest, stream));
    if handshake(&mut box_tls.conn, &mut box_tls.sock).is_err() {
        return deny(Refusal::BadRequest);
    }
    if box_tls
        .conn
        .server_name()
        .is_some_and(|presented| !presented.eq_ignore_ascii_case(name))
    {
        return finish(box_tls, deny(Refusal::BadRequest));
    }
    let (head, body) = match read_head(&mut box_tls) {
        Ok(parsed) => parsed,
        Err(refusal) => return finish(box_tls, deny(refusal)),
    };
    if !head.target.starts_with('/') {
        let _ = respond(&mut box_tls, 400, Refusal::BadRequest);
        return finish(box_tls, deny(Refusal::BadRequest));
    }
    if session.context.credentials.known().found_in_head(&head) {
        let _ = respond(&mut box_tls, 403, Refusal::KnownSecret);
        return finish(box_tls, deny(Refusal::KnownSecret));
    }
    let request = lend::Request {
        shared,
        session,
        destination,
        name,
        route: &route,
        head: &head,
    };
    // A host that is both a repository remote and a package registry keeps
    // its remote's route, and a registry the broker lends a credential for
    // keeps the credential route, but a package download from either is
    // still judged (ADR 0029). Only a registry credential is carried on it.
    let lent_registry = session
        .context
        .credentials
        .lent(&destination.host)
        .map(|lent| lent.family() == guard_contracts::CredentialFamilyV1::PackageRegistry);
    let registry_artifact = matches!(route, Route::Credential(_))
        && session.context.packages.is_some()
        && (session.context.pins.registry(&destination.host)
            || crate::policy::package_host(&destination.host)
            || lent_registry == Some(true))
        && lent_registry != Some(false)
        && (crate::registry_fetch::artifact(&head.target).is_some()
            || crate::registry_verdict::archive_like(&head.target));
    let event = match route {
        Route::Credential(_) if registry_artifact => {
            crate::registry_lend::refused(&mut box_tls, &request)
                .unwrap_or_else(|| crate::registry_fetch::fetch(&mut box_tls, &request))
        }
        Route::Credential(_) | Route::Screened(_) => lend::forward(&mut box_tls, &request, &body),
        Route::Outbox => crate::outbox_serve::local(&mut box_tls, &request, &body),
        Route::Registry(_) => crate::registry_fetch::fetch(&mut box_tls, &request),
        _ => web_read(&mut box_tls, &request),
    };
    finish(box_tls, event)
}

/// One bounded `GET` or `HEAD` to an unknown host.
fn web_read(box_tls: &mut BoxTls, request: &lend::Request<'_>) -> Event {
    let lend::Request {
        session,
        destination,
        name,
        head,
        shared,
        ..
    } = *request;
    let deny = |box_tls: &mut BoxTls, status, refusal| {
        let _ = respond(box_tls, status, refusal);
        audit::refusal_event(&session.id, refusal, Some(destination))
    };
    if let Err(refusal) = admit_web_read(session, head, name, &head.target) {
        return deny(box_tls, 403, refusal);
    }
    let mut upstream = match upstream(request) {
        Ok(upstream) => upstream,
        Err(refusal) => return deny(box_tls, 502, refusal),
    };
    let outgoing = rebuilt_head(head, &head.target, &host_header(destination, 443));
    if upstream
        .tls
        .write_all(&outgoing)
        .and_then(|()| upstream.tls.flush())
        .is_err()
    {
        return deny(box_tls, 502, Refusal::Upstream);
    }
    // The response ends where its framing says, not when the remote closes.
    let mut framed = response_frame::response(&mut upstream.tls, head);
    let (received, _) = copy_bounded(&mut framed, box_tls, shared.config.max_web_read_response);
    drop(framed);
    Event {
        sent: outgoing.len() as u64,
        received,
        ..upstream.through
    }
}

/// Connect to the destination and verify its TLS against the public roots.
pub(crate) fn upstream(request: &lend::Request<'_>) -> Result<Upstream, Refusal> {
    let lend::Request {
        shared,
        session,
        destination,
        name,
        route,
        ..
    } = *request;
    connect_upstream(shared, session, destination, name, route)
}

/// [`upstream`] with its own TLS configuration: a cluster's authority and
/// client certificate rather than the public roots.
pub(crate) fn upstream_with(
    request: &lend::Request<'_>,
    tls: std::sync::Arc<rustls::ClientConfig>,
) -> Result<Upstream, Refusal> {
    let lend::Request {
        shared,
        session,
        destination,
        name,
        route,
        ..
    } = *request;
    connect_with(shared, session, (destination, name, route), tls)
}

/// [`upstream`] from its parts, for a request the broker makes itself.
pub(crate) fn connect_upstream(
    shared: &Shared,
    session: &Session,
    destination: &Destination,
    name: &str,
    route: &Route,
) -> Result<Upstream, Refusal> {
    let tls = shared.upstream_tls.clone();
    connect_with(shared, session, (destination, name, route), tls)
}

fn connect_with(
    shared: &Shared,
    session: &Session,
    (destination, name, route): (&Destination, &str, &Route),
    tls: std::sync::Arc<rustls::ClientConfig>,
) -> Result<Upstream, Refusal> {
    let socket = open_upstream(shared, session, destination, route)?;
    let server_name = ServerName::try_from(name.to_owned()).map_err(|_| Refusal::Upstream)?;
    let client = ClientConnection::new(tls, server_name).map_err(|_| Refusal::Upstream)?;
    let through = audit::event(&session.id, route, Some(destination), 0, 0).through(&socket);
    Ok(Upstream {
        tls: StreamOwned::new(client, socket),
        through,
    })
}

/// A plain-HTTP request in absolute form (`GET http://host/path`).
pub(crate) fn plain(
    mut stream: TcpStream,
    shared: &Shared,
    session: &Session,
    head: &Head,
    rest: Vec<u8>,
) -> Event {
    let Some((destination, target)) = absolute_target(&head.target) else {
        let _ = respond(&mut stream, 400, Refusal::BadRequest);
        return audit::refusal_event(&session.id, Refusal::BadRequest, None);
    };
    let route = crate::server::route_now(shared, session, &destination);
    let deny = |stream: &mut TcpStream, status, refusal| {
        let _ = respond(stream, status, refusal);
        audit::refusal_event(&session.id, refusal, Some(&destination))
    };
    match route {
        Route::Deny(refusal) => deny(&mut stream, 403, refusal),
        Route::SelfCheck => crate::self_check::answer(&mut stream, session, head, &destination),
        // A mediated registry is read only over TLS, where its downloads are checked.
        Route::Credential(_) | Route::Screened(_) | Route::Outbox | Route::Registry(_) => {
            deny(&mut stream, 502, Refusal::Upstream)
        }
        Route::WebRead => {
            let Host::Name(name) = &destination.host else {
                return deny(&mut stream, 403, Refusal::RawAddress);
            };
            if let Err(refusal) = admit_web_read(session, head, name, &target) {
                return deny(&mut stream, 403, refusal);
            }
            let mut upstream = match open_upstream(shared, session, &destination, &route) {
                Ok(upstream) => upstream,
                Err(refusal) => return deny(&mut stream, 502, refusal),
            };
            let request = rebuilt_head(head, &target, &host_header(&destination, 80));
            if upstream.write_all(&request).is_err() {
                return deny(&mut stream, 502, Refusal::Upstream);
            }
            let (received, _) = copy_bounded(
                &mut upstream,
                &mut stream,
                shared.config.max_web_read_response,
            );
            audit::event(
                &session.id,
                &route,
                Some(&destination),
                request.len() as u64,
                received,
            )
            .through(&upstream)
        }
        Route::Tunnel(_) => {
            let mut upstream = match open_upstream(shared, session, &destination, &route) {
                Ok(upstream) => upstream,
                Err(refusal) => return deny(&mut stream, 502, refusal),
            };
            let request = rebuilt_head(head, &target, &host_header(&destination, 80));
            if upstream.write_all(&request).is_err() || upstream.write_all(&rest).is_err() {
                return deny(&mut stream, 502, Refusal::Upstream);
            }
            // A pinned host may take a body: it flows after the head.
            let through =
                audit::event(&session.id, &route, Some(&destination), 0, 0).through(&upstream);
            let (sent, received) = splice(stream, upstream);
            Event {
                sent: request.len() as u64 + rest.len() as u64 + sent,
                received,
                ..through
            }
        }
    }
}

/// The web-read rule for one request, then the bytes it spends: the head
/// as received and the host name it names. `target` is the origin-form
/// target, which a cloud action pack may name as more than a read
/// (GSB-T101); that is refused, since nobody pinned this host. Policy could
/// permit a named class there, so the refusal records a proposal with both
/// choices, and an answer to it lets the request through (GSB-T113). A
/// refusal the stored effect policy made is the policy's answer, and no
/// saved answer overrides it.
pub(crate) fn admit_web_read(
    session: &Session,
    head: &Head,
    name: &str,
    target: &str,
) -> Result<(), Refusal> {
    let body = head.has_body()?;
    policy::web_read(&head.method, head.target.len(), body)?;
    let built_in = crate::http_effect::web_read(&session.context.packs, name, &head.method, target);
    let digest = crate::effect_release::http_target_digest(name, &head.method, target);
    let effect = crate::http_effect::governed(
        &session.context.effect_policy,
        built_in,
        crate::http_effect::Crossing::Unpinned,
        digest.as_ref().map(|d| d.as_str()),
    );
    let by_policy = effect.tier > built_in.tier;
    if !effect.passes() && (by_policy || !proposal_answered(session, effect, name, head, target)) {
        return Err(Refusal::UnpinnedEffect);
    }
    charge_read(session, head, name)
}

/// The web-read bounds for a read the pinned route's policy already
/// decided: method, body and target size, then the bytes it spends. The
/// policy for hosts nobody pinned does not apply to it.
pub(crate) fn admit_pinned_read(session: &Session, head: &Head, name: &str) -> Result<(), Refusal> {
    let body = head.has_body()?;
    policy::web_read(&head.method, head.target.len(), body)?;
    charge_read(session, head, name)
}

fn charge_read(session: &Session, head: &Head, name: &str) -> Result<(), Refusal> {
    session
        .budget()
        .charge(head.size as u64 + name.len() as u64)
}

/// Whether an answer to the proposal for this refused request lets it
/// through; records the proposal when none does. `unknown` is never
/// proposed: no policy can permit it.
fn proposal_answered(
    session: &Session,
    effect: crate::http_effect::Classified,
    name: &str,
    head: &Head,
    target: &str,
) -> bool {
    use crate::effect_release;
    let headers = head.forwarded_headers();
    effect_release::proposal(
        &session.id,
        effect.id,
        effect.tier,
        name,
        &head.method,
        target,
        &headers,
    )
    .is_some_and(|proposal| {
        effect_release::check(session.context.release.as_deref(), &proposal).releases()
    })
}

/// Split `http://host[:port]/path?query` into its destination and the
/// origin-form target. Credentials in the URL and fragments are refused.
pub(crate) fn absolute_target(target: &str) -> Option<(Destination, String)> {
    if !target
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
    {
        return None;
    }
    let url = url::Url::parse(target).ok()?;
    if url.scheme() != "http"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let host = match url.host()? {
        url::Host::Domain(name) => Host::parse(name)?,
        url::Host::Ipv4(address) => Host::Address(address.into()),
        url::Host::Ipv6(address) => Host::Address(address.into()),
    };
    let port = url.port_or_known_default()?;
    if port == 0 {
        return None;
    }
    let mut origin = url.path().to_owned();
    if let Some(query) = url.query() {
        origin.push('?');
        origin.push_str(query);
    }
    Some((Destination { host, port }, origin))
}

pub(crate) fn host_header(destination: &Destination, default_port: u16) -> String {
    let host = match &destination.host {
        Host::Address(std::net::IpAddr::V6(address)) => format!("[{address}]"),
        host => host.to_string(),
    };
    if destination.port == default_port {
        host
    } else {
        format!("{host}:{}", destination.port)
    }
}

/// The request head sent upstream, built from parsed parts. The box's own
/// `Host` header is replaced with the destination the route admitted.
fn rebuilt_head(head: &Head, target: &str, host: &str) -> Vec<u8> {
    let mut out = format!("{} {} HTTP/1.1\r\nHost: {host}\r\n", head.method, target);
    for (name, value) in head.forwarded_headers() {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        out.push_str(&name);
        out.push_str(": ");
        out.push_str(&value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

fn server_config(
    chain: &[rustls::pki_types::CertificateDer<'static>],
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain.to_vec(), key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn handshake(connection: &mut ServerConnection, socket: &mut Prefixed) -> io::Result<()> {
    while connection.is_handshaking() {
        let (read, written) = connection.complete_io(socket)?;
        if read == 0 && written == 0 && connection.is_handshaking() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(())
}

fn finish(mut box_tls: BoxTls, event: Event) -> Event {
    box_tls.conn.send_close_notify();
    let _ = box_tls.flush();
    let _ = box_tls.sock.stream.shutdown(std::net::Shutdown::Both);
    event
}

/// A socket with bytes already read off it in front. The box may send its
/// TLS hello in the same packet as the `CONNECT`.
pub(crate) struct Prefixed {
    prefix: Vec<u8>,
    offset: usize,
    stream: TcpStream,
}

impl Prefixed {
    fn new(prefix: Vec<u8>, stream: TcpStream) -> Self {
        Prefixed {
            prefix,
            offset: 0,
            stream,
        }
    }
}

impl Read for Prefixed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.offset < self.prefix.len() {
            let available = &self.prefix[self.offset..];
            let count = available.len().min(buffer.len());
            buffer[..count].copy_from_slice(&available[..count]);
            self.offset += count;
            return Ok(count);
        }
        // Waiting for the box to send is the client's time, not the broker's.
        crate::request_clock::waiting(|| self.stream.read(buffer))
    }
}

impl Write for Prefixed {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
#[path = "terminate_tests.rs"]
mod tests;
