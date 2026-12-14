//! The broker end to end: a box client on one side, local stand-ins for
//! real hosts on the other, and a resolver that maps synthetic names to
//! them. Nothing here leaves the loopback interface.

use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine;
use guard_egress_broker::{
    upstream_tls, Audit, Authority, Broker, Config, Context, Event, Host, PinInputs, Pins, Profile,
    Refusal, Resolve, Session,
};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};

const PINNED: &str = "code.example.test";
const UNKNOWN: &str = "docs.example.test";
const PRIVATE: &str = "intranet.example.test";

/// Maps synthetic names to local stand-ins. A name on the refused list
/// answers the way the system resolver answers a private address.
struct FakeResolver {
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

#[derive(Default)]
struct Recorder(Mutex<Vec<Event>>);

impl Audit for Recorder {
    fn record(&self, event: &Event) {
        self.0.lock().unwrap().push(event.clone());
    }
}

impl Recorder {
    fn events(&self) -> Vec<Event> {
        self.0.lock().unwrap().clone()
    }
}

/// A raw TCP echo server: whatever arrives goes back.
fn echo_server() -> SocketAddr {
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
fn answer_with_head(stream: &mut (impl Read + Write)) {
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

fn http_server() -> SocketAddr {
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
fn https_server(public: &Authority, name: &str) -> SocketAddr {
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

fn roots_for(authority: &Authority) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(authority.certificate_der().to_vec()))
        .unwrap();
    roots
}

struct Rig {
    broker: Broker,
    box_authority: Arc<Authority>,
    audit: Arc<Recorder>,
    dev_port: u16,
}

fn rig(config: Config) -> Rig {
    let public = Authority::generate().unwrap();
    let names = HashMap::from([
        (PINNED.to_owned(), echo_server()),
        (UNKNOWN.to_owned(), https_server(&public, UNKNOWN)),
        ("plain.example.test".to_owned(), http_server()),
    ]);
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
    fn session(&self, profile: Profile, budget: u64) -> Arc<Session> {
        let context = Context {
            profile,
            pins: Pins::derive(&PinInputs {
                remotes: vec![format!("https://{PINNED}/example-org/app.git")],
                development_ports: vec![self.dev_port],
                ..PinInputs::default()
            }),
            credential_hosts: BTreeSet::new(),
            reserved_ports: BTreeSet::new(),
        };
        self.broker.open(Session::new(context, budget).unwrap())
    }

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(("127.0.0.1", self.broker.port())).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
    }
}

/// The `Proxy-Authorization` value a box client derives from its proxy URL.
fn authorization(session: &Session) -> String {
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

fn read_response(stream: &mut impl Read) -> (u16, String, String) {
    let mut text = Vec::new();
    let _ = stream.read_to_end(&mut text);
    let text = String::from_utf8_lossy(&text).into_owned();
    let status = text
        .get(9..12)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let refusal = text
        .lines()
        .find_map(|line| line.strip_prefix("X-Guard-Refusal: "))
        .unwrap_or_default()
        .to_owned();
    (status, refusal, text)
}

/// Send a `CONNECT` and return the status line's code and the socket.
fn connect_to(rig: &Rig, session: &Session, authority: &str) -> (u16, String, TcpStream) {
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
    let head = String::from_utf8_lossy(&head).into_owned();
    let status = head.get(9..12).and_then(|c| c.parse().ok()).unwrap_or(0);
    let refusal = head
        .lines()
        .find_map(|line| line.strip_prefix("X-Guard-Refusal: "))
        .unwrap_or_default()
        .to_owned();
    (status, refusal, stream)
}

fn box_tls(rig: &Rig, stream: TcpStream, name: &str) -> StreamOwned<ClientConnection, TcpStream> {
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

#[test]
fn a_connection_without_the_session_credential_is_refused() {
    let rig = rig(Config::default());
    let mut stream = rig.connect();
    write!(
        stream,
        "CONNECT {PINNED}:443 HTTP/1.1\r\nHost: {PINNED}:443\r\n\r\n"
    )
    .unwrap();
    let (status, refusal, text) = read_response(&mut stream);
    assert_eq!((status, refusal.as_str()), (407, "broker_proxy_identity"));
    assert!(text.contains("Proxy-Authenticate: Basic"));
}

#[test]
fn a_closed_session_no_longer_reaches_anything() {
    let rig = rig(Config::default());
    let session = rig.session(Profile::Standard, 4096);
    rig.broker.close(&session);
    let (status, refusal, _) = connect_to(&rig, &session, &format!("{PINNED}:443"));
    assert_eq!((status, refusal.as_str()), (407, "broker_proxy_identity"));
}

#[test]
fn a_pinned_host_passes_through_untouched() {
    let rig = rig(Config::default());
    let session = rig.session(Profile::Strict, 4096);
    let (status, _, mut stream) = connect_to(&rig, &session, &format!("{PINNED}:443"));
    assert_eq!(status, 200);
    stream.write_all(b"opaque tls bytes").unwrap();
    let mut echoed = [0u8; 16];
    stream.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"opaque tls bytes");
    drop(stream);
    thread::sleep(Duration::from_millis(200));
    let events = rig.audit.events();
    let event = events.iter().find(|e| e.route == "tunnel").unwrap();
    assert_eq!(event.host, PINNED);
    assert_eq!(event.sent, 16);
}

#[test]
fn the_strict_profile_refuses_unknown_hosts() {
    let rig = rig(Config::default());
    let session = rig.session(Profile::Strict, 4096);
    let (status, refusal, _) = connect_to(&rig, &session, &format!("{UNKNOWN}:443"));
    assert_eq!((status, refusal.as_str()), (403, "broker_unknown_host"));
}

#[test]
fn raw_addresses_and_guard_ports_are_refused() {
    let rig = rig(Config::default());
    let session = rig.session(Profile::Standard, 4096);
    let cases = [
        ("198.51.100.7:443".to_owned(), "broker_raw_address"),
        (
            format!("127.0.0.1:{}", rig.broker.port()),
            "broker_guard_service",
        ),
        ("127.0.0.1:1".to_owned(), "broker_local_service"),
    ];
    for (authority, code) in cases {
        let (status, refusal, _) = connect_to(&rig, &session, &authority);
        assert_eq!(status, 403, "{authority}");
        assert_eq!(refusal, code, "{authority}");
    }
}

#[test]
fn a_name_that_resolves_inside_is_refused_after_the_rule_admits_the_request() {
    // The broker looks a name up only for a request the web-read rule
    // admits, so a refused request never becomes a DNS query.
    let rig = rig(Config::default());
    let session = rig.session(Profile::Standard, 4096);
    let (status, _, stream) = connect_to(&rig, &session, &format!("{PRIVATE}:443"));
    assert_eq!(status, 200);
    let mut tls = box_tls(&rig, stream, PRIVATE);
    write!(tls, "GET / HTTP/1.1\r\nHost: {PRIVATE}\r\n\r\n").unwrap();
    let (status, refusal, _) = read_response(&mut tls);
    assert_eq!((status, refusal.as_str()), (502, "broker_internal_address"));
}

#[test]
fn a_pinned_development_port_is_reached_on_loopback() {
    let rig = rig(Config::default());
    let session = rig.session(Profile::Strict, 4096);
    let (status, _, mut stream) =
        connect_to(&rig, &session, &format!("localhost:{}", rig.dev_port));
    assert_eq!(status, 200);
    stream.write_all(b"ping").unwrap();
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"ping");
    drop(stream);
    thread::sleep(Duration::from_millis(200));
    // The event names the broker's own outbound port, so an observer at the
    // service can match what it received to the broker.
    let events = rig.audit.events();
    let event = events.iter().find(|e| e.route == "tunnel").unwrap();
    assert!(event
        .upstream_port
        .is_some_and(|port| port != 0 && port != rig.dev_port));
}

#[test]
fn an_unknown_host_gets_one_bounded_read_through_the_box_authority() {
    let rig = rig(Config::default());
    let session = rig.session(Profile::Standard, 4096);
    let (status, _, stream) = connect_to(&rig, &session, &format!("{UNKNOWN}:443"));
    assert_eq!(status, 200);
    let mut tls = box_tls(&rig, stream, UNKNOWN);
    write!(
        tls,
        "GET /guide?page=2 HTTP/1.1\r\nHost: {UNKNOWN}\r\nAccept: text/html\r\nProxy-Connection: keep-alive\r\n\r\n"
    )
    .unwrap();
    let (status, _, text) = read_response(&mut tls);
    assert_eq!(status, 200);
    // The upstream saw a rebuilt head: its own Host, no proxy headers, one
    // request per connection.
    assert!(text.contains("GET /guide?page=2 HTTP/1.1\r\nHost: docs.example.test\r\n"));
    assert!(text.contains("Connection: close"));
    assert!(!text.to_ascii_lowercase().contains("proxy-connection"));
    assert!(session.budget().spent() > 0);
    thread::sleep(Duration::from_millis(200));
    let events = rig.audit.events();
    let event = events.iter().find(|e| e.route == "web-read").unwrap();
    assert!(event.host.starts_with("unknown:"));
    assert!(!event.host.contains("docs"));
    assert!(event.upstream_port.is_some());
}

#[test]
fn an_unknown_host_refuses_writes_inside_tls() {
    let rig = rig(Config::default());
    let session = rig.session(Profile::Standard, 4096);
    let (_, _, stream) = connect_to(&rig, &session, &format!("{UNKNOWN}:443"));
    let mut tls = box_tls(&rig, stream, UNKNOWN);
    write!(
        tls,
        "POST /upload HTTP/1.1\r\nHost: {UNKNOWN}\r\nContent-Length: 4\r\n\r\ndata"
    )
    .unwrap();
    let (status, refusal, _) = read_response(&mut tls);
    assert_eq!((status, refusal.as_str()), (403, "broker_web_read_method"));
}

#[test]
fn the_web_read_budget_runs_out() {
    let rig = rig(Config::default());
    let session = rig.session(Profile::Standard, 200);
    let mut codes = Vec::new();
    for _ in 0..4 {
        let (_, _, stream) = connect_to(&rig, &session, &format!("{UNKNOWN}:443"));
        let mut tls = box_tls(&rig, stream, UNKNOWN);
        write!(tls, "GET /a HTTP/1.1\r\nHost: {UNKNOWN}\r\n\r\n").unwrap();
        let (status, refusal, _) = read_response(&mut tls);
        codes.push((status, refusal));
    }
    assert_eq!(codes[0].0, 200);
    assert!(codes
        .iter()
        .any(|(status, refusal)| *status == 403 && refusal == "broker_web_read_budget"));
    assert!(session.budget().spent() <= 200);
}

#[test]
fn plain_http_follows_the_same_rule() {
    let rig = rig(Config::default());
    let session = rig.session(Profile::Standard, 4096);
    let mut stream = rig.connect();
    write!(
        stream,
        "GET http://plain.example.test/page HTTP/1.1\r\nHost: plain.example.test\r\nProxy-Authorization: {}\r\n\r\n",
        authorization(&session)
    )
    .unwrap();
    let (status, _, text) = read_response(&mut stream);
    assert_eq!(status, 200);
    assert!(text.contains("GET /page HTTP/1.1\r\nHost: plain.example.test\r\n"));

    let mut stream = rig.connect();
    write!(
        stream,
        "PUT http://plain.example.test/page HTTP/1.1\r\nHost: plain.example.test\r\nProxy-Authorization: {}\r\nContent-Length: 2\r\n\r\nhi",
        authorization(&session)
    )
    .unwrap();
    let (status, refusal, _) = read_response(&mut stream);
    assert_eq!((status, refusal.as_str()), (403, "broker_web_read_method"));
}

#[test]
fn past_the_connection_cap_the_broker_answers_busy() {
    let rig = rig(Config {
        max_connections: 1,
        idle: Duration::from_secs(3),
        ..Config::default()
    });
    let _held = rig.connect();
    // Let the accept loop admit the held connection first.
    for _ in 0..50 {
        if rig.broker.active_connections() == 1 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let mut stream = rig.connect();
    let (status, refusal, _) = read_response(&mut stream);
    assert_eq!((status, refusal.as_str()), (503, "broker_busy"));
}

#[test]
fn a_malformed_head_is_refused() {
    let rig = rig(Config::default());
    let mut stream = rig.connect();
    stream.write_all(b"get / HTTP/1.1\r\n\r\n").unwrap();
    let (status, refusal, _) = read_response(&mut stream);
    assert_eq!((status, refusal.as_str()), (400, "broker_bad_request"));
}
