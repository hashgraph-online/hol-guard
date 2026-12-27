//! Placeholder exchange at the bound destination, end to end (GSB-T192):
//! the box holds a placeholder, the broker swaps it for the value only in
//! a request to the host the gate binds it to, and no value comes back.

mod rig;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;

use guard_egress_broker::{Authority, Config, Context, Credentials, Exchanges, Host, Profile};
use rig::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use zeroize::Zeroizing;

const BOUND: &str = "api.example.test";
const OTHER: &str = "other.example.test";
/// Synthetic: no service ever issued it.
const VALUE: &str = "synthetic-workspace-secret-value-0001";

/// Answers `/echo` with the `Authorization` value it received and anything
/// else with `ok`, and records each request head.
fn server(public: &Authority, name: &str, seen: Arc<Mutex<Vec<String>>>) -> SocketAddr {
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
            let (config, seen) = (config.clone(), seen.clone());
            thread::spawn(move || {
                let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), stream);
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match tls.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                // Read the request body too, so closing never resets the
                // connection under a response the broker is still reading.
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let mut request_body = vec![0u8; length];
                if tls.read_exact(&mut request_body).is_err() {
                    return;
                }
                let body = if head.starts_with("GET /echo") {
                    head.lines()
                        .find_map(|line| line.strip_prefix("Authorization: "))
                        .unwrap_or_default()
                        .to_owned()
                } else {
                    "ok".to_owned()
                };
                seen.lock().unwrap().push(head);
                let _ = write!(
                    tls,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    address
}

struct Setup {
    rig: Rig,
    seen: Arc<Mutex<Vec<String>>>,
}

fn setup() -> Setup {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let served = seen.clone();
    let rig = rig_with(Config::default(), move |public| {
        vec![
            (BOUND.to_owned(), server(public, BOUND, served.clone())),
            (OTHER.to_owned(), server(public, OTHER, served)),
        ]
    });
    Setup { rig, seen }
}

/// A session that binds the synthetic value to `BOUND`, and its placeholder.
fn context() -> (Context, String) {
    let mut exchanges = Exchanges::default();
    let placeholder = exchanges
        .bind(
            Host::parse(BOUND).unwrap(),
            Zeroizing::new(VALUE.to_owned()),
        )
        .unwrap();
    let mut credentials = Credentials::default();
    assert!(credentials.register_known(VALUE.as_bytes()));
    let context = Context {
        profile: Profile::Standard,
        credentials,
        exchanges,
        ..Context::default()
    };
    (context, placeholder)
}

/// One request through the broker: status, refusal code, body.
fn request(setup: &Setup, context: Context, host: &str, head: &str) -> (u16, String, Vec<u8>) {
    let session = setup.rig.session_with(context, 64 * 1024);
    let (status, _, stream) = connect_to(&setup.rig, &session, &format!("{host}:443"));
    assert_eq!(status, 200);
    let mut tls = box_tls(&setup.rig, stream, host);
    write!(tls, "{head}").unwrap();
    tls.flush().unwrap();
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response);
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(response.len());
    let text = String::from_utf8_lossy(&response[..split]).into_owned();
    let status = text.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0);
    let refusal = text
        .lines()
        .find_map(|line| line.strip_prefix("X-Guard-Refusal: "))
        .unwrap_or_default()
        .to_owned();
    let body = response.get(split + 4..).unwrap_or_default().to_vec();
    (status, refusal, body)
}

fn carries(bytes: &[u8], text: &str) -> bool {
    bytes
        .windows(text.len())
        .any(|window| window == text.as_bytes())
}

#[test]
fn the_bound_host_gets_the_value_in_place_of_the_placeholder() {
    let setup = setup();
    let (context, placeholder) = context();
    let head = format!(
        "POST /v1/items HTTP/1.1\r\nHost: {BOUND}\r\nAuthorization: Bearer {placeholder}\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    let (status, refusal, body) = request(&setup, context, BOUND, &head);
    assert_eq!(
        (status, refusal.as_str(), body.as_slice()),
        (200, "", &b"ok"[..])
    );
    let seen = setup.seen.lock().unwrap();
    assert!(seen[0].contains(&format!("Authorization: Bearer {VALUE}")));
    assert!(!seen[0].contains(&placeholder));
}

#[test]
fn another_host_gets_the_placeholder_as_the_box_sent_it() {
    let setup = setup();
    let (context, placeholder) = context();
    let head = format!(
        "GET /page HTTP/1.1\r\nHost: {OTHER}\r\nAuthorization: Bearer {placeholder}\r\n\r\n"
    );
    let (status, _, _) = request(&setup, context, OTHER, &head);
    assert_eq!(status, 200);
    let seen = setup.seen.lock().unwrap();
    assert!(!seen.iter().any(|head| head.contains(VALUE)));
}

#[test]
fn a_response_that_reflects_the_value_never_reaches_the_box() {
    let setup = setup();
    let (context, placeholder) = context();
    let head = format!(
        "GET /echo HTTP/1.1\r\nHost: {BOUND}\r\nAuthorization: Bearer {placeholder}\r\n\r\n"
    );
    let (_, _, body) = request(&setup, context, BOUND, &head);
    assert!(!carries(&body, VALUE));
    let event = setup.rig.audit.wait_for("credential");
    assert_eq!(event.refusal, Some("broker_known_secret"));
}

#[test]
fn a_box_that_holds_the_value_cannot_send_it_anywhere() {
    let setup = setup();
    let (context, _) = context();
    let head =
        format!("GET /page HTTP/1.1\r\nHost: {BOUND}\r\nAuthorization: Bearer {VALUE}\r\n\r\n");
    let (status, refusal, _) = request(&setup, context, BOUND, &head);
    assert_eq!((status, refusal.as_str()), (403, "broker_known_secret"));
    assert!(setup.seen.lock().unwrap().is_empty());
}

#[test]
fn a_push_to_a_bound_host_meets_the_held_effect_refusal() {
    let setup = setup();
    let (context, placeholder) = context();
    let head = format!(
        "POST /example-org/storefront.git/git-receive-pack HTTP/1.1\r\nHost: {BOUND}\r\nAuthorization: Bearer {placeholder}\r\nContent-Length: 2\r\n\r\n00"
    );
    let (status, refusal, _) = request(&setup, context, BOUND, &head);
    assert_eq!((status, refusal.as_str()), (403, "broker_held_effect"));
    assert!(setup.seen.lock().unwrap().is_empty());
}

/// A session whose box holds `VALUE` itself, as a lease, with `OTHER`
/// pinned as a read host.
fn leased() -> Context {
    let mut credentials = Credentials::default();
    assert!(credentials.register_lease(VALUE.as_bytes()));
    Context {
        profile: Profile::Standard,
        pins: guard_egress_broker::Pins::derive(&guard_egress_broker::pins::PinInputs {
            catalog_hosts: vec![OTHER.to_owned()],
            ..Default::default()
        }),
        credentials,
        ..Context::default()
    }
}

#[test]
fn a_leased_value_cannot_reach_a_pinned_host_in_a_body() {
    // GSB-T072: before, a pinned host got a blind tunnel and the body left.
    let setup = setup();
    let body = format!("{{\"note\":\"{VALUE}\"}}");
    let head = format!(
        "POST /v1/notes HTTP/1.1\r\nHost: {OTHER}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, refusal, _) = request(&setup, leased(), OTHER, &head);
    assert_eq!((status, refusal.as_str()), (403, "broker_known_secret"));
    assert!(!setup
        .seen
        .lock()
        .unwrap()
        .iter()
        .any(|h| h.contains("/v1/notes")));
}

#[test]
fn a_box_with_a_lease_still_reads_a_pinned_host() {
    let setup = setup();
    let head = format!("GET /page HTTP/1.1\r\nHost: {OTHER}\r\n\r\n");
    let (status, refusal, body) = request(&setup, leased(), OTHER, &head);
    assert_eq!(
        (status, refusal.as_str(), body.as_slice()),
        (200, "", &b"ok"[..])
    );
}

#[test]
fn a_box_with_a_lease_still_posts_to_a_pinned_host_with_its_own_headers() {
    // The screened route reads the request for the leased value and sends
    // anything else on as the box wrote it, as the tunnel it replaced did.
    let setup = setup();
    let body = "{\"note\":\"ordinary\"}";
    let head = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: {OTHER}\r\nCookie: session=synthetic-cookie\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, refusal, answer) = request(&setup, leased(), OTHER, &head);
    assert_eq!(
        (status, refusal.as_str(), answer.as_slice()),
        (200, "", &b"ok"[..])
    );
    let seen = setup.seen.lock().unwrap();
    let sent = seen
        .iter()
        .find(|head| head.contains("/v1/messages"))
        .expect("the post reached the host");
    assert!(sent
        .to_ascii_lowercase()
        .contains("cookie: session=synthetic-cookie"));
}
