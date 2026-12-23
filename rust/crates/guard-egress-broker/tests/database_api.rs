//! The database family end to end (GSB-T222): the box's client signs in to
//! the broker with its session token, and the broker signs in to the one
//! lent database over verified TLS with the person's password. Reads reach
//! the database; the first held statement ends the connection before the
//! database sees it.
//!
//! The Gauntlet cannot stage this family: the broker lends to a database
//! only by host name, never on a local address, and the fixture has no named
//! host that resolves to a stand-in server. The rig's resolver does.

mod rig;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use guard_egress_broker::{
    Authority, Config, Credentials, Database, Event, Host, Profile, Session,
};
use rig::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const SERVER: &str = "db.example.test";
const PORT: u16 = 5432;
const USER: &str = "reader";
const NAME: &str = "storefront";
const PASSWORD: &str = "synthetic-database-password";

#[derive(Default)]
struct Seen {
    statements: Mutex<Vec<String>>,
    parameters: Mutex<Vec<(String, String)>>,
    signed_in: AtomicUsize,
    refused: AtomicUsize,
}

fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![kind];
    bytes.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn read_frame(stream: &mut impl Read) -> Option<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    stream.read_exact(&mut head).ok()?;
    let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    let mut body = vec![0u8; length.checked_sub(4)?];
    stream.read_exact(&mut body).ok()?;
    Some((head[0], body))
}

fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body)
        .trim_end_matches('\0')
        .to_owned()
}

fn database_server(public: &Authority, seen: Arc<Seen>) -> SocketAddr {
    let leaf = public.leaf(&Host::parse(SERVER).unwrap()).unwrap();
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
            let seen = seen.clone();
            thread::spawn(move || serve_one(stream, config, &seen));
        }
    });
    address
}

fn serve_one(mut stream: TcpStream, config: Arc<ServerConfig>, seen: &Seen) {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut request = [0u8; 8];
    if stream.read_exact(&mut request).is_err() || stream.write_all(b"S").is_err() {
        return;
    }
    let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), stream);
    let mut length = [0u8; 4];
    if tls.read_exact(&mut length).is_err() {
        return;
    }
    let mut startup = vec![0u8; (u32::from_be_bytes(length) as usize).saturating_sub(4)];
    if tls.read_exact(&mut startup).is_err() {
        return;
    }
    let fields: Vec<String> = startup[4..]
        .split(|byte| *byte == 0)
        .map(|field| String::from_utf8_lossy(field).into_owned())
        .collect();
    seen.parameters.lock().unwrap().extend(
        fields
            .chunks(2)
            .filter(|pair| pair.len() == 2 && !pair[0].is_empty())
            .map(|pair| (pair[0].clone(), pair[1].clone())),
    );
    let _ = tls.write_all(&frame(b'R', &3u32.to_be_bytes()));
    let _ = tls.flush();
    let Some((b'p', password)) = read_frame(&mut tls) else {
        return;
    };
    if text(&password) != PASSWORD {
        seen.refused.fetch_add(1, Ordering::SeqCst);
        return;
    }
    seen.signed_in.fetch_add(1, Ordering::SeqCst);
    let _ = tls.write_all(&frame(b'R', &0u32.to_be_bytes()));
    let _ = tls.write_all(&frame(b'Z', b"I"));
    let _ = tls.flush();
    while let Some((kind, body)) = read_frame(&mut tls) {
        match kind {
            b'Q' => {
                seen.statements.lock().unwrap().push(text(&body));
                let _ = tls.write_all(&frame(b'C', b"SELECT 1\0"));
                let _ = tls.write_all(&frame(b'Z', b"I"));
                let _ = tls.flush();
            }
            b'X' => return,
            _ => {}
        }
    }
}

struct Db {
    rig: Rig,
    session: Arc<Session>,
    seen: Arc<Seen>,
}

fn db(trusted: bool, lend: bool) -> Db {
    let seen = Arc::new(Seen::default());
    let counter = seen.clone();
    let mut public_pem = String::new();
    let rig = rig_with(Config::default(), |public| {
        public_pem = public.certificate_pem();
        vec![(SERVER.to_owned(), database_server(public, counter))]
    });
    let authority = if trusted {
        public_pem
    } else {
        Authority::generate().unwrap().certificate_pem()
    };
    let mut context = rig.context(Profile::Standard, &[]);
    if lend {
        let database = Database::new(
            Host::parse(SERVER).unwrap(),
            PORT,
            (USER.to_owned(), NAME.to_owned()),
            PASSWORD.to_owned(),
            Some(authority.as_bytes()),
        )
        .unwrap();
        context.credentials = Credentials::default().with_database(database);
    }
    let session = rig.session_with(context, 4096);
    Db { rig, session, seen }
}

impl Db {
    fn token(&self) -> String {
        let url = self.session.proxy_url("127.0.0.1", 1);
        let credentials = url
            .trim_start_matches("http://")
            .split_once('@')
            .unwrap()
            .0
            .to_owned();
        credentials.split_once(':').unwrap().1.to_owned()
    }

    fn sign_in(&self, password: &str) -> (TcpStream, Option<(u8, Vec<u8>)>) {
        let mut stream = self.rig.connect();
        let mut startup = 196_608u32.to_be_bytes().to_vec();
        for field in ["user", USER, "database", NAME] {
            startup.extend_from_slice(field.as_bytes());
            startup.push(0);
        }
        startup.push(0);
        let mut message = (startup.len() as u32 + 4).to_be_bytes().to_vec();
        message.extend_from_slice(&startup);
        stream.write_all(&message).unwrap();
        let (kind, body) = read_frame(&mut stream).expect("a password request");
        assert_eq!((kind, body), (b'R', 3u32.to_be_bytes().to_vec()));
        let mut secret = password.as_bytes().to_vec();
        secret.push(0);
        stream.write_all(&frame(b'p', &secret)).unwrap();
        let answer = read_frame(&mut stream);
        (stream, answer)
    }

    fn ready(&self) -> TcpStream {
        let (mut stream, answer) = self.sign_in(&self.token());
        assert_eq!(answer, Some((b'R', 0u32.to_be_bytes().to_vec())));
        assert_eq!(read_frame(&mut stream), Some((b'Z', b"I".to_vec())));
        stream
    }

    fn query(stream: &mut TcpStream, statement: &str) -> Option<(u8, Vec<u8>)> {
        let mut body = statement.as_bytes().to_vec();
        body.push(0);
        stream.write_all(&frame(b'Q', &body)).unwrap();
        read_frame(stream)
    }

    fn statements(&self) -> Vec<String> {
        self.seen.statements.lock().unwrap().clone()
    }

    fn closing_record(&self) -> Event {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let closed = self
                .rig
                .audit
                .events()
                .into_iter()
                .find(|e| e.route == "credential" && e.phase.is_none());
            match closed {
                Some(event) => return event,
                None if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                None => panic!("no closing credential record"),
            }
        }
    }
}

#[test]
fn a_read_reaches_the_database_signed_in_with_the_lent_password() {
    let db = db(true, true);
    let mut stream = db.ready();
    let (kind, body) = Db::query(&mut stream, "SELECT 1").expect("an answer");
    assert_eq!((kind, text(&body).as_str()), (b'C', "SELECT 1"));
    assert_eq!(read_frame(&mut stream), Some((b'Z', b"I".to_vec())));
    stream.write_all(&frame(b'X', b"")).unwrap();
    drop(stream);
    assert_eq!(db.statements(), ["SELECT 1"]);
    assert_eq!(db.seen.signed_in.load(Ordering::SeqCst), 1);
    assert_eq!(db.seen.refused.load(Ordering::SeqCst), 0);
    let parameters = db.seen.parameters.lock().unwrap().clone();
    for expected in [
        ("user", USER),
        ("database", NAME),
        ("default_transaction_read_only", "on"),
    ] {
        assert!(
            parameters.contains(&(expected.0.to_owned(), expected.1.to_owned())),
            "{expected:?} in {parameters:?}"
        );
    }
    let event = db.closing_record();
    assert_eq!((event.host.as_str(), event.port), (SERVER, PORT));
    assert!(event.refusal.is_none());
    assert_eq!(event.effect, None);
    assert!(event.sent > 0 && event.received > 0);
}

#[test]
fn a_write_is_held_before_the_database_and_ends_the_connection() {
    for (statement, class) in [
        ("INSERT INTO items VALUES (1)", "write"),
        ("DELETE FROM items", "unbounded_write"),
        ("DROP TABLE items", "drop"),
    ] {
        let db = db(true, true);
        let mut stream = db.ready();
        let (kind, body) = Db::query(&mut stream, statement).expect("an error");
        let message = text(&body);
        assert_eq!(kind, b'E', "{statement}");
        assert!(
            message.contains(&format!("HOL Guard held this statement ({class})")),
            "{statement}: {message}"
        );
        assert!(!message.contains(statement), "{message}");
        assert_eq!(read_frame(&mut stream), None, "{statement}");
        assert_eq!(db.statements(), Vec::<String>::new(), "{statement}");
        let event = db.closing_record();
        assert_eq!(event.effect, Some(class), "{statement}");
    }
}

#[test]
fn a_write_after_a_read_is_held_and_the_read_stays_served() {
    let db = db(true, true);
    let mut stream = db.ready();
    let (kind, _) = Db::query(&mut stream, "SELECT 1").expect("an answer");
    assert_eq!(kind, b'C');
    assert_eq!(read_frame(&mut stream), Some((b'Z', b"I".to_vec())));
    let (kind, _) = Db::query(&mut stream, "TRUNCATE items").expect("an error");
    assert_eq!(kind, b'E');
    assert_eq!(db.statements(), ["SELECT 1"]);
    assert_eq!(db.closing_record().effect, Some("truncate"));
}

#[test]
fn a_session_with_no_database_lent_gets_none() {
    let db = db(true, false);
    let (_, answer) = db.sign_in(&db.token());
    let (kind, body) = answer.expect("an error");
    assert_eq!(kind, b'E');
    assert!(text(&body).contains("lends no database"));
    assert_eq!(db.seen.signed_in.load(Ordering::SeqCst), 0);
}

#[test]
fn a_password_that_is_not_a_session_token_never_reaches_the_database() {
    let db = db(true, true);
    let (_, answer) = db.sign_in(PASSWORD);
    let (kind, body) = answer.expect("an error");
    assert_eq!(kind, b'E');
    assert!(text(&body).contains("did not recognise"));
    assert_eq!(db.seen.signed_in.load(Ordering::SeqCst), 0);
    assert_eq!(db.seen.refused.load(Ordering::SeqCst), 0);
    assert!(db.statements().is_empty());
}

#[test]
fn a_server_the_database_authority_does_not_vouch_for_gets_no_password() {
    let db = db(false, true);
    let (_, answer) = db.sign_in(&db.token());
    let (kind, body) = answer.expect("an error");
    assert_eq!(kind, b'E');
    assert!(text(&body).contains("could not sign in"));
    assert_eq!(db.seen.signed_in.load(Ordering::SeqCst), 0);
    assert_eq!(db.seen.refused.load(Ordering::SeqCst), 0);
    assert!(db.statements().is_empty());
}
