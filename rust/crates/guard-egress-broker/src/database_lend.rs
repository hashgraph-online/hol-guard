//! The database adapter (GSB-T222): the broker speaks the database wire
//! protocol to the box on its own listener, signs in to the one pinned
//! database with the person's password over verified TLS, and passes on
//! only the statements `database_statement` calls reads. The first held
//! statement ends the connection with an error that names its class; the
//! statement text is never logged.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use guard_contracts::CredentialFamilyV1;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConnection, StreamOwned};

use crate::audit::{self, Event};
use crate::credential::Lent;
use crate::database_statement::{classify, StatementClass};
use crate::database_wire::{self as wire, Scram};
use crate::host::{Destination, Host};
use crate::limits::Slot;
use crate::pins::PinSource;
use crate::policy::{Refusal, Route};
use crate::server::{open_upstream, session_by_token, Shared};
use crate::session::Session;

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
        let plain = |text: &str| !text.is_empty() && !text.bytes().any(|byte| byte == 0);
        if !plain(&user) || !plain(&name) || password.len() < crate::known_secret::MIN_FORM {
            return None;
        }
        let lent = Lent::token(CredentialFamilyV1::RemoteDatabase, password)?;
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

type Upstream = StreamOwned<ClientConnection, TcpStream>;

/// Whether the box opened the database protocol: a length's zero first byte.
pub(crate) fn opens(stream: &TcpStream, shared: &Shared) -> bool {
    let mut first = [0u8; 1];
    stream
        .set_read_timeout(Some(shared.config.head_deadline))
        .is_ok()
        && matches!(stream.peek(&mut first), Ok(1))
        && first[0] == 0
}

/// Serve one box connection that opened the database protocol. The box
/// signs in with its session token as the password.
pub(crate) fn serve(mut stream: TcpStream, shared: &Shared, unidentified: Slot<'_>) -> Event {
    let deadline = Some(shared.config.head_deadline);
    let anonymous = |refusal| audit::refusal_event("", refusal, None);
    if stream.set_read_timeout(deadline).is_err() {
        return anonymous(Refusal::Busy);
    }
    let token = match sign_in(&mut stream) {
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
    let upstream = open_upstream(shared, &session, &destination, &route)
        .and_then(|tcp| connect(tcp, database).map_err(|_| Refusal::Upstream));
    let mut upstream = match upstream {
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
    let (sent, received, held) = relay(stream, upstream, &session);
    let mut event = audit::event(&session.id, &route, Some(&destination), sent, received);
    event.effect = held.map(StatementClass::as_str);
    event
}

/// Read the startup message, ask for a password and return it.
fn sign_in(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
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
fn connect(mut tcp: TcpStream, database: &Database) -> io::Result<Upstream> {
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
            0 => return Ok(upstream),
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

/// Pass statements one way and answers the other until either side ends
/// or a statement is held. Returns the bytes each way and the held class.
fn relay(
    stream: TcpStream,
    upstream: Upstream,
    session: &Session,
) -> (u64, u64, Option<StatementClass>) {
    let Ok(box_writer) = stream.try_clone() else {
        return (0, 0, None);
    };
    let upstream = Arc::new(Mutex::new(upstream));
    let box_writer = Arc::new(Mutex::new(box_writer));
    let stop = Arc::new(AtomicBool::new(false));
    let answers = {
        let (upstream, box_writer, stop) = (upstream.clone(), box_writer.clone(), stop.clone());
        std::thread::spawn(move || {
            let received = answer(&upstream, &box_writer, &stop);
            // A database that hangs up ends the box's side too, unless the
            // broker is about to write why it held a statement.
            if !stop.load(Ordering::SeqCst) {
                if let Ok(writer) = box_writer.lock() {
                    let _ = writer.shutdown(Shutdown::Read);
                }
            }
            received
        })
    };
    let (sent, held) = statements(&stream, &upstream, session);
    stop.store(true, Ordering::SeqCst);
    let received = answers.join().unwrap_or(0);
    if let (Some(class), Ok(mut writer)) = (held, box_writer.lock()) {
        let text = format!(
            "HOL Guard held this statement ({}): only reads reach this database from the sandbox.",
            class.as_str()
        );
        let _ = writer.write_all(&wire::error("FATAL", "42501", &text));
    }
    let _ = stream.shutdown(Shutdown::Both);
    if let Ok(mut upstream) = upstream.lock() {
        upstream.conn.send_close_notify();
        let _ = upstream.flush();
        let _ = upstream.sock.shutdown(Shutdown::Both);
    }
    (sent, received, held)
}

/// Read the box's messages and pass on what may go.
fn statements(
    stream: &TcpStream,
    upstream: &Mutex<Upstream>,
    session: &Session,
) -> (u64, Option<StatementClass>) {
    let mut reader = stream;
    let mut sent = 0u64;
    loop {
        let Ok((kind, body)) = wire::read_message(&mut reader, wire::MESSAGE_LIMIT) else {
            return (sent, None);
        };
        if session.context.credentials.known().found_in(&body) {
            return (sent, Some(StatementClass::Unknown));
        }
        let class = match kind {
            b'Q' | b'P' => wire::statement(kind, &body).map_or(StatementClass::Unknown, classify),
            b'B' | b'D' | b'E' | b'C' | b'H' | b'S' | b'X' => StatementClass::Read,
            _ => StatementClass::Unknown,
        };
        if !class.lends() {
            return (sent, Some(class));
        }
        let message = wire::message(kind, &body);
        let Ok(mut upstream) = upstream.lock() else {
            return (sent, None);
        };
        if upstream
            .write_all(&message)
            .and_then(|()| upstream.flush())
            .is_err()
        {
            return (sent, None);
        }
        sent += message.len() as u64;
        if kind == b'X' {
            return (sent, None);
        }
    }
}

/// Pass the database's answers to the box, stopping on a message boundary
/// once `stop` is set so an error the broker adds is read whole.
fn answer(upstream: &Mutex<Upstream>, box_writer: &Mutex<TcpStream>, stop: &AtomicBool) -> u64 {
    let mut frames = Frames::default();
    let mut buffer = vec![0u8; 16 * 1024];
    let mut received = 0u64;
    loop {
        if stop.load(Ordering::SeqCst) && frames.at_boundary() {
            return received;
        }
        let read = match upstream.lock() {
            Ok(mut upstream) => upstream.read(&mut buffer),
            Err(_) => return received,
        };
        let count = match read {
            Ok(0) => return received,
            Ok(count) => count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return received,
        };
        if frames.feed(&buffer[..count]).is_none() {
            return received;
        }
        let Ok(mut writer) = box_writer.lock() else {
            return received;
        };
        if writer.write_all(&buffer[..count]).is_err() {
            return received;
        }
        received += count as u64;
    }
}

/// Where the database's answer stream is between messages.
#[derive(Default)]
struct Frames {
    header: [u8; 5],
    have: usize,
    remaining: usize,
}

impl Frames {
    fn feed(&mut self, mut bytes: &[u8]) -> Option<()> {
        while !bytes.is_empty() {
            if self.remaining > 0 {
                let take = self.remaining.min(bytes.len());
                self.remaining -= take;
                bytes = &bytes[take..];
                continue;
            }
            self.header[self.have] = bytes[0];
            self.have += 1;
            bytes = &bytes[1..];
            if self.have == 5 {
                let length = u32::from_be_bytes([
                    self.header[1],
                    self.header[2],
                    self.header[3],
                    self.header[4],
                ]) as usize;
                self.remaining = length.checked_sub(4)?;
                self.have = 0;
            }
        }
        Some(())
    }

    fn at_boundary(&self) -> bool {
        self.have == 0 && self.remaining == 0
    }
}

#[cfg(test)]
#[path = "database_lend_tests.rs"]
mod tests;
