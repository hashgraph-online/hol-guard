//! The broker end to end: a box client on one side, local stand-ins for
//! real hosts on the other, and a resolver that maps synthetic names to
//! them. Nothing here leaves the loopback interface.

mod rig;

use std::io::{Read, Write};
use std::thread;
use std::time::Duration;

use guard_egress_broker::{Config, Profile};
use rig::*;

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
    let event = rig.audit.wait_for("tunnel");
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
fn a_port_guard_takes_after_a_session_opened_is_refused() {
    // The daemon moves onto the pinned development port while the session
    // lives: its own reserved ports are from when it opened, so the broker
    // asks again on every local route.
    let rig = rig(Config::default());
    let session = rig.session(Profile::Strict, 4096);
    let daemon = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(0));
    let now = daemon.clone();
    rig.broker.reserve_live(std::sync::Arc::new(move || {
        std::iter::once(now.load(std::sync::atomic::Ordering::SeqCst)).collect()
    }));
    let target = format!("localhost:{}", rig.dev_port);
    let (status, _, _) = connect_to(&rig, &session, &target);
    assert_eq!(status, 200);
    daemon.store(rig.dev_port, std::sync::atomic::Ordering::SeqCst);
    let (status, refusal, _) = connect_to(&rig, &session, &target);
    assert_eq!((status, refusal.as_str()), (403, "broker_guard_service"));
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
    // The event names the broker's own outbound port, so an observer at the
    // service can match what it received to the broker.
    let event = rig.audit.wait_for("tunnel");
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
    drop(tls);
    let event = rig.audit.wait_for("web-read");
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
fn the_self_check_host_is_answered_by_the_broker_and_says_only_whether_it_exchanged() {
    use guard_egress_broker::self_check::{self, SELF_CHECK_HOST};
    let rig = rig(Config::default());
    let mut context = rig.context(Profile::Standard, &[]);
    let placeholder = self_check::bind(&mut context.exchanges).unwrap();
    let session = rig.session_with(context, 4096);
    let ask = |header: &str| {
        let mut stream = rig.connect();
        write!(
            stream,
            "GET http://{SELF_CHECK_HOST}/ HTTP/1.1\r\nHost: {SELF_CHECK_HOST}\r\nProxy-Authorization: {}\r\n{header}\r\n",
            authorization(&session)
        )
        .unwrap();
        let (status, _, text) = read_response(&mut stream);
        assert!(!text.contains(&placeholder));
        status
    };
    assert_eq!(ask(&format!("X-Guard-Self-Check: {placeholder}\r\n")), 204);
    assert_eq!(ask(""), 409);
    let answered = rig.audit.wait_for("self-check");
    assert_eq!(answered.host, SELF_CHECK_HOST);
    assert!(answered.setup_us.is_some(), "a self-check answer is timed");
    // A tunnel to it is refused: it is never a destination.
    let (status, refusal, _) = connect_to(&rig, &session, &format!("{SELF_CHECK_HOST}:443"));
    assert_eq!((status, refusal.as_str()), (403, "broker_unknown_host"));
}

#[test]
fn past_the_connection_cap_the_broker_answers_busy() {
    // Deadlines far past the test's length: the held connection keeps its
    // place until it is dropped, however slowly the test host runs.
    let rig = rig(Config {
        max_connections: 1,
        idle: Duration::from_secs(120),
        head_deadline: Duration::from_secs(120),
        ..Config::default()
    });
    let held = rig.connect();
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
    assert_eq!(rig.broker.active_connections(), 1);
    drop(held);
}

#[test]
fn a_silent_connection_gives_its_place_back_at_its_deadline() {
    let rig = rig(Config {
        max_connections: 1,
        idle: Duration::from_millis(300),
        head_deadline: Duration::from_millis(300),
        ..Config::default()
    });
    let _silent = rig.connect();
    let mut admitted = false;
    for _ in 0..100 {
        admitted |= rig.broker.active_connections() == 1;
        if admitted && rig.broker.active_connections() == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(rig.broker.active_connections(), 0);
    let mut stream = rig.connect();
    stream.write_all(b"not a request\r\n\r\n").unwrap();
    let (status, _, _) = read_response(&mut stream);
    assert_ne!(status, 503);
}

#[test]
fn silent_connections_fill_only_the_unidentified_pool() {
    // A deadline long enough that the silent connection still holds its place
    // when the second one arrives, however slowly the test host runs.
    let rig = rig(Config {
        max_unidentified: 1,
        head_deadline: Duration::from_secs(2),
        ..Config::default()
    });
    let _silent = rig.connect();
    // Wait for the silent connection's worker to take the only place, not just
    // for the accept loop to count it.
    for _ in 0..50 {
        if rig.broker.unidentified_connections() == 1 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(rig.broker.unidentified_connections(), 1);
    let mut stream = rig.connect();
    let (status, refusal, _) = read_response(&mut stream);
    assert_eq!((status, refusal.as_str()), (503, "broker_busy"));
    // The silent connection runs out of time and gives its place back.
    for _ in 0..250 {
        if rig.broker.active_connections() == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(rig.broker.active_connections(), 0);
}

#[test]
fn a_malformed_head_is_refused() {
    let rig = rig(Config::default());
    let mut stream = rig.connect();
    stream.write_all(b"get / HTTP/1.1\r\n\r\n").unwrap();
    let (status, refusal, _) = read_response(&mut stream);
    assert_eq!((status, refusal.as_str()), (400, "broker_bad_request"));
}

#[test]
fn a_connection_the_audit_cannot_record_is_never_made() {
    // S6: with the record store full or locked, the broker reaches nothing:
    // not a pinned port, and not an unknown host's name.
    let rig = rig(Config::default());
    rig.audit.1.store(true, std::sync::atomic::Ordering::SeqCst);
    let strict = rig.session(Profile::Strict, 4096);
    let (status, refusal, _) = connect_to(&rig, &strict, &format!("localhost:{}", rig.dev_port));
    assert_eq!(
        (status, refusal.as_str()),
        (502, "broker_audit_unavailable")
    );
    let event = rig.audit.wait_for("deny");
    assert_eq!(event.refusal, Some("broker_audit_unavailable"));
    assert_eq!(event.upstream_port, None);

    let session = rig.session(Profile::Standard, 4096);
    let (status, _, stream) = connect_to(&rig, &session, &format!("{UNKNOWN}:443"));
    assert_eq!(status, 200);
    let mut tls = box_tls(&rig, stream, UNKNOWN);
    let request = format!("GET / HTTP/1.1\r\nHost: {UNKNOWN}\r\n\r\n");
    tls.write_all(request.as_bytes()).unwrap();
    let (status, refusal, _) = read_response(&mut tls);
    assert_eq!(
        (status, refusal.as_str()),
        (502, "broker_audit_unavailable")
    );
    // The read was admitted and charged before the audit refused it; the
    // name was never looked up, so no lookup was charged on top.
    assert!(session.budget().spent() <= (request.len() + UNKNOWN.len()) as u64);
}
