//! The broker test rig: a box client on one side, local stand-ins for
//! real hosts on the other, and a resolver that maps synthetic names to
//! them. Nothing here leaves the loopback interface.
#![allow(dead_code)]

use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine;
use guard_egress_broker::{
    upstream_tls, Audit, Authority, Broker, Config, Context, Credentials, Event, Host, PinInputs,
    Pins, Profile, Refusal, Resolve, Session,
};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};

pub const PINNED: &str = "code.example.test";
pub const UNKNOWN: &str = "docs.example.test";
pub const PRIVATE: &str = "intranet.example.test";

/// Maps synthetic names to local stand-ins. A name on the refused list
/// answers the way the system resolver answers a private address.
pub struct FakeResolver {
    names: HashMap<String, SocketAddr>,
}

impl Resolve for FakeResolver {
    fn resolve(&self, host: &Host, _port: u16) -> Result<Vec<SocketAddr>, Refusal> {
        let Host::Name(name) = host else {
            return Err(Refusal::RawAddress);
        };
        if name == PRIVATE {
            return Err(Refusal::InternalAddress);
        }
        self.names
            .get(name)
            .map(|address| vec![*address])
            .ok_or(Refusal::Unresolved)
    }
}

/// Keeps every record; refuses every opening record while `refuse` is set,
/// like a log whose store is full or locked.
#[derive(Default)]
pub struct Recorder(Mutex<Vec<Event>>, pub std::sync::atomic::AtomicBool);

impl Audit for Recorder {
    fn record(&self, event: &Event) {
        self.0.lock().unwrap().push(event.clone());
    }

    fn admit(&self, _event: &Event) -> bool {
        !self.1.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Recorder {
    pub fn events(&self) -> Vec<Event> {
        self.0.lock().unwrap().clone()
    }

    /// The first event on `route`, waiting up to five seconds for the
    /// broker to record it after the connection closes.
    pub fn wait_for(&self, route: &str) -> Event {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(event) = self.events().into_iter().find(|e| e.route == route) {
                return event;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no {route} event recorded"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// A raw TCP echo server: whatever arrives goes back.
pub fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            thread::spawn(move || {
                let mut buffer = [0u8; 4096];
                while let Ok(read) = stream.read(&mut buffer) {
                    if read == 0 || stream.write_all(&buffer[..read]).is_err() {
                        return;
                    }
                }
            });
        }
    });
    address
}

/// Read one request head and answer `200` with the head as the body.
pub fn answer_with_head(stream: &mut (impl Read + Write)) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        head.len()
    );
    let _ = stream.write_all(&head);
    let _ = stream.flush();
}

pub fn http_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            thread::spawn(move || answer_with_head(&mut stream));
        }
    });
    address
}

/// An HTTPS stand-in for a public host, with a certificate from `public`.
pub fn https_server(public: &Authority, name: &str) -> SocketAddr {
    let leaf = public.leaf(&Host::parse(name).unwrap()).unwrap();
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(leaf.chain.clone(), leaf.key())
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let config = config.clone();
            thread::spawn(move || {
                let connection = ServerConnection::new(config).unwrap();
                let mut tls = StreamOwned::new(connection, stream);
                answer_with_head(&mut tls);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    address
}

pub fn roots_for(authority: &Authority) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(authority.certificate_der().to_vec()))
        .unwrap();
    roots
}

pub struct Rig {
    pub broker: Broker,
    pub box_authority: Arc<Authority>,
    pub audit: Arc<Recorder>,
    pub dev_port: u16,
}

pub fn rig(config: Config) -> Rig {
    rig_with(config, |_| Vec::new())
}

/// A rig whose resolver also knows the stand-ins `extra` starts, each given
/// the authority the public roots trust.
pub fn rig_with(
    config: Config,
    extra: impl FnOnce(&Authority) -> Vec<(String, SocketAddr)>,
) -> Rig {
    let public = Authority::generate().unwrap();
    let mut names = HashMap::from([
        (PINNED.to_owned(), echo_server()),
        (UNKNOWN.to_owned(), https_server(&public, UNKNOWN)),
        ("plain.example.test".to_owned(), http_server()),
    ]);
    names.extend(extra(&public));
    let box_authority = Arc::new(Authority::generate().unwrap());
    let audit = Arc::new(Recorder::default());
    let broker = Broker::start(guard_egress_broker::Parts {
        config,
        authority: box_authority.clone(),
        resolver: Arc::new(FakeResolver { names }),
        audit: audit.clone(),
        upstream_tls: upstream_tls(roots_for(&public)).unwrap(),
    })
    .unwrap();
    Rig {
        broker,
        box_authority,
        audit,
        dev_port: echo_server().port(),
    }
}

impl Rig {
    /// The context every test starts from: the pinned read host, `remotes`
    /// and the development port, nothing lent. The pinned host is a catalog
    /// read, not a remote, because a repository remote is never tunnelled.
    pub fn context(&self, profile: Profile, remotes: &[String]) -> Context {
        Context {
            profile,
            pins: Pins::derive(&PinInputs {
                remotes: remotes.to_vec(),
                catalog_hosts: vec![PINNED.to_owned()],
                development_ports: vec![self.dev_port],
                ..PinInputs::default()
            }),
            credentials: Credentials::default(),
            reserved_ports: BTreeSet::new(),
            outbox: None,
            exchanges: Default::default(),
            packs: Default::default(),
            release: None,
            effect_policy: Default::default(),
            packages: None,
        }
    }

    pub fn session(&self, profile: Profile, budget: u64) -> Arc<Session> {
        self.session_with(self.context(profile, &[]), budget)
    }

    pub fn session_with(&self, context: Context, budget: u64) -> Arc<Session> {
        self.broker.open(Session::new(context, budget).unwrap())
    }

    pub fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(("127.0.0.1", self.broker.port())).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
    }
}

/// The `Proxy-Authorization` value a box client derives from its proxy URL.
pub fn authorization(session: &Session) -> String {
    let url = session.proxy_url("127.0.0.1", 1);
    let credentials = url
        .trim_start_matches("http://")
        .split_once('@')
        .unwrap()
        .0
        .to_owned();
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(credentials)
    )
}

/// Read one response to its end. The status is `0` unless the response is
/// whole: a head through its blank line and, when it names a length, exactly
/// that many body bytes. A cut response never reads as a success.
pub fn read_response(stream: &mut impl Read) -> (u16, String, String) {
    let mut bytes = Vec::new();
    // A TLS peer that closes without a close notice ends in an error; what
    // arrived before it is judged by its framing below.
    let _ = stream.read_to_end(&mut bytes);
    let whole = framed(&bytes);
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let status = text
        .get(9..12)
        .and_then(|code| code.parse().ok())
        .filter(|_| whole)
        .unwrap_or(0);
    let refusal = text
        .lines()
        .find_map(|line| line.strip_prefix("X-Guard-Refusal: "))
        .unwrap_or_default()
        .to_owned();
    (status, refusal, text)
}

/// Whether `bytes` hold a whole head and, when the head names a length,
/// exactly that many body bytes after it.
fn framed(bytes: &[u8]) -> bool {
    let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&bytes[..end]);
    let length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())?
    });
    length.is_none_or(|length| bytes.len() - (end + 4) == length)
}

/// Send a `CONNECT` and return the status line's code and the socket.
pub fn connect_to(rig: &Rig, session: &Session, authority: &str) -> (u16, String, TcpStream) {
    let mut stream = rig.connect();
    write!(
        stream,
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: {}\r\n\r\n",
        authorization(session)
    )
    .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    // A head cut before its blank line is no answer.
    let whole = head.ends_with(b"\r\n\r\n");
    let head = String::from_utf8_lossy(&head).into_owned();
    let status = head
        .get(9..12)
        .and_then(|c| c.parse().ok())
        .filter(|_| whole)
        .unwrap_or(0);
    let refusal = head
        .lines()
        .find_map(|line| line.strip_prefix("X-Guard-Refusal: "))
        .unwrap_or_default()
        .to_owned();
    (status, refusal, stream)
}

pub fn box_tls(
    rig: &Rig,
    stream: TcpStream,
    name: &str,
) -> StreamOwned<ClientConnection, TcpStream> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots_for(&rig.box_authority))
    .with_no_client_auth();
    let connection = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(name.to_owned()).unwrap(),
    )
    .unwrap();
    StreamOwned::new(connection, stream)
}
