//! The database adapter (GSB-T222): the broker speaks the database wire
//! protocol to the box on its own listener, signs in to the one pinned
//! database with the person's password over verified TLS, and passes on
//! only the statements `database_statement` calls reads. The first held
//! statement ends the connection with an error that names its class; the
//! statement text is never logged.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use guard_contracts::CredentialFamilyV1;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConnection, StreamOwned};

use crate::audit::{self, Event};
use crate::credential::Lent;
use crate::database_statement::StatementClass;
use crate::database_wire::{self as wire, Scram};
use crate::host::{Destination, Host};
use crate::limits::{Budgeted, Deadline, Slot};
use crate::pins::PinSource;
use crate::policy::{Refusal, Route};
use crate::server::{open_upstream, session_by_token, Shared};

/// How long the upstream reader waits before it lets a writer have the
/// connection.
const POLL: Duration = Duration::from_millis(25);
const AUTH_LIMIT: usize = 64 * 1024;
const PASSWORD_LIMIT: usize = 1024;

/// The one database a session's statements go to.
pub struct Database {
    host: Host,
    port: u16,
    user: String,
    name: String,
    /// The password, as a credential the known-secret filter registers.
    lent: Lent,
    upstream: Arc<rustls::ClientConfig>,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Database")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// Whether a user or database name is one the box's client reads as a name:
/// not empty, no control byte, and nothing libpq would take as a connection
/// string in its place (an `=`, or a `postgres://` prefix).
pub fn database_name_is_plain(text: &str) -> bool {
    !text.is_empty()
        && !text.chars().any(char::is_control)
        && !text.contains('=')
        && !text.starts_with("postgres://")
        && !text.starts_with("postgresql://")
}

impl Database {
    /// A database on `host`, verified against `authority_pem` when the
    /// person keeps one for it, else against the public web roots. Refused
    /// for an address or a local name, port zero, an empty user or
    /// database name, or a password the filter cannot hold.
    pub fn new(
        host: Host,
        port: u16,
        (user, name): (String, String),
        password: String,
        authority_pem: Option<&[u8]>,
    ) -> Option<Self> {
        if !matches!(host, Host::Name(_)) || host.is_local() || port == 0 {
            return None;
        }
        if !database_name_is_plain(&user)
            || !database_name_is_plain(&name)
            || password.len() < crate::known_secret::MIN_FORM
        {
            return None;
        }
        let lent = Lent::password(CredentialFamilyV1::RemoteDatabase, password)?;
        let roots = match authority_pem {
            Some(pem) => {
                let mut store = rustls::RootCertStore::empty();
                for certificate in CertificateDer::pem_slice_iter(pem) {
                    store.add(certificate.ok()?).ok()?;
                }
                (!store.is_empty()).then_some(store)?
            }
            None => rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            },
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let upstream = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Some(Database {
            host,
            port,
            user,
            name,
            lent,
            upstream: Arc::new(upstream),
        })
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The user the broker signs in as; the box's client names it too.
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The database's name; the box's client names it too.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn lent(&self) -> &Lent {
        &self.lent
    }
}

pub(crate) type Upstream = StreamOwned<ClientConnection, TcpStream>;

/// Whether the box opened the database protocol: a length's zero first byte.
///
/// `None` when no first byte came within `within`: the connection is not
/// admitted at all, rather than handed to another protocol's reader.
pub(crate) fn opens(stream: &TcpStream, within: std::time::Duration) -> Option<bool> {
    let mut first = [0u8; 1];
    if within.is_zero() || stream.set_read_timeout(Some(within)).is_err() {
        return None;
    }
    match stream.peek(&mut first) {
        Ok(1) => Some(first[0] == 0),
        _ => None,
    }
}

/// Serve one box connection that opened the database protocol. The box
/// signs in with its session token as the password.
pub(crate) fn serve(
    mut stream: TcpStream,
    shared: &Shared,
    unidentified: Slot<'_>,
    within: std::time::Duration,
) -> Event {
    let anonymous = |refusal| audit::refusal_event("", refusal, None);
    // The whole sign-in shares what is left of the admission deadline, so a
    // box that trickles bytes cannot hold an unidentified slot past it, and
    // each read waits no longer than the idle limit any other read has.
    let idle = shared.config.idle;
    let token = match crate::request_clock::waiting(|| {
        sign_in(&mut Deadline::new(&stream, within, idle))
    }) {
        Ok(Some(token)) => token,
        _ => return anonymous(Refusal::BadRequest),
    };
    drop(unidentified);
    let Some(session) = session_by_token(shared, &token) else {
        refuse(
            &mut stream,
            "28P01",
            "HOL Guard did not recognise this session.",
        );
        return anonymous(Refusal::ProxyIdentity);
    };
    let Some(_held) = Slot::take(&session.connections, shared.config.max_per_session) else {
        refuse(
            &mut stream,
            "53300",
            "HOL Guard is at this session's connection limit.",
        );
        return audit::refusal_event(&session.id, Refusal::Busy, None);
    };
    let Some(database) = session.context.credentials.database() else {
        refuse(
            &mut stream,
            "28000",
            "HOL Guard lends no database to this session.",
        );
        return audit::refusal_event(&session.id, Refusal::HeldEffect, None);
    };
    let destination = Destination {
        host: database.host.clone(),
        port: database.port,
    };
    let route = Route::Credential(PinSource::DatabaseConfiguration);
    let upstream = open_upstream(shared, &session, &destination, &route).and_then(|tcp| {
        connect(
            tcp,
            database,
            shared.config.connect_timeout,
            shared.config.idle,
        )
        .map_err(|_| Refusal::Upstream)
    });
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(refusal) => {
            refuse(
                &mut stream,
                "08001",
                "HOL Guard could not sign in to the database.",
            );
            return audit::refusal_event(&session.id, refusal, Some(&destination));
        }
    };
    let idle = Some(shared.config.idle);
    if stream.set_read_timeout(idle).is_err()
        || upstream.sock.set_read_timeout(Some(POLL)).is_err()
        || stream.write_all(&wire::authentication(0)).is_err()
    {
        return audit::refusal_event(&session.id, Refusal::Upstream, Some(&destination));
    }
    let (sent, received, held) = crate::database_relay::relay(stream, upstream, &session);
    let mut event = audit::event(&session.id, &route, Some(&destination), sent, received);
    event.effect = held.map(StatementClass::as_str);
    event
}

/// Read the startup message, ask for a password and return it.
fn sign_in(stream: &mut Deadline<'_>) -> io::Result<Option<Vec<u8>>> {
    let Some(parameters) = wire::read_startup(stream)? else {
        return Ok(None);
    };
    if parameters.iter().any(|(name, _)| name == "replication") {
        return Ok(None);
    }
    stream.write_all(&wire::authentication(3))?;
    let (kind, mut body) = wire::read_message(stream, PASSWORD_LIMIT)?;
    if kind != b'p' || body.pop() != Some(0) {
        return Ok(None);
    }
    Ok(Some(body))
}

fn refuse(stream: &mut TcpStream, code: &str, text: &str) {
    let _ = stream.write_all(&wire::error("FATAL", code, text));
    let _ = stream.shutdown(Shutdown::Both);
}

/// Open TLS to the database and sign in as the pinned user.
/// Sign in upstream. The whole exchange, TLS included, shares one budget of
/// `within`; once signed in the socket returns to the `idle` limit.
fn connect(
    tcp: TcpStream,
    database: &Database,
    within: Duration,
    idle: Duration,
) -> io::Result<Upstream> {
    let mut tcp = Budgeted::new(tcp, within);
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "database sign-in");
    let mut request = 8u32.to_be_bytes().to_vec();
    request.extend_from_slice(&wire::SSL_REQUEST.to_be_bytes());
    tcp.write_all(&request)?;
    let mut answer = [0u8; 1];
    tcp.read_exact(&mut answer)?;
    if answer != *b"S" {
        return Err(invalid());
    }
    let Host::Name(name) = &database.host else {
        return Err(invalid());
    };
    let server = ServerName::try_from(name.clone()).map_err(|_| invalid())?;
    let connection =
        ClientConnection::new(database.upstream.clone(), server).map_err(|_| invalid())?;
    let mut upstream = StreamOwned::new(connection, tcp);
    upstream.write_all(&wire::startup(&[
        ("user", &database.user),
        ("database", &database.name),
        ("client_encoding", "UTF8"),
        ("default_transaction_read_only", "on"),
        // The statement screen reads a backslash in a plain string as an
        // ordinary byte. A database or role that turns this off would read
        // it as an escape, so the session pins it on; a startup setting
        // outranks both, and the screen holds every `SET`.
        ("standard_conforming_strings", "on"),
    ]))?;
    let password = database.lent.key_pair().1.as_bytes();
    let mut scram: Option<Scram> = None;
    loop {
        let (kind, body) = wire::read_message(&mut upstream, AUTH_LIMIT)?;
        if kind != b'R' || body.len() < 4 {
            return Err(invalid());
        }
        let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        let data = &body[4..];
        let reply = match code {
            0 => {
                let StreamOwned { conn, sock } = upstream;
                sock.tcp.set_read_timeout(Some(idle))?;
                sock.tcp.set_write_timeout(Some(idle))?;
                return Ok(StreamOwned::new(conn, sock.tcp));
            }
            3 => {
                let mut reply = password.to_vec();
                reply.push(0);
                reply
            }
            10 if data
                .split(|byte| *byte == 0)
                .any(|name| name == b"SCRAM-SHA-256") =>
            {
                let exchange = Scram::new().ok_or_else(invalid)?;
                let first = exchange.first();
                scram = Some(exchange);
                first
            }
            11 => scram
                .as_mut()
                .and_then(|exchange| exchange.respond(data, password))
                .ok_or_else(invalid)?,
            12 if scram.as_ref().is_some_and(|exchange| exchange.verify(data)) => continue,
            _ => return Err(invalid()),
        };
        upstream.write_all(&wire::message(b'p', &reply))?;
        upstream.flush()?;
    }
}

#[cfg(test)]
#[path = "database_lend_tests.rs"]
mod tests;
