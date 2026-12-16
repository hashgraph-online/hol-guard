//! Lent credentials end to end (GSB-T081, T085): the box's git reaches a
//! credential host through the broker, which adds the credential only to a
//! fetch, refuses a push, and refuses any request that carries a lent value.

mod rig;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use base64::Engine;
use guard_contracts::CredentialFamilyV1;
use guard_egress_broker::{
    Authority, Config, Credentials, EffectRelease, HeldEffect, Host, Lent, Profile, Release,
    Session,
};
use rig::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const GIT: &str = "git.example.test";
const USER: &str = "example-user";
const SECRET: &str = "synthetic-lent-secret-value";

/// Every request head and body the stand-in received, in order.
type Seen = Arc<Mutex<Vec<String>>>;

/// An HTTPS stand-in that records the request head and body it received,
/// answers `200` echoing them, and counts the connections that reached it.
/// The echo is what a careless remote does: the broker must not let a lent
/// credential come back through it.
fn recording_server(
    public: &Authority,
    name: &str,
    hits: Arc<AtomicUsize>,
    record: Seen,
) -> SocketAddr {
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
            hits.fetch_add(1, Ordering::SeqCst);
            let config = config.clone();
            let record = record.clone();
            thread::spawn(move || {
                let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), stream);
                let mut seen = Vec::new();
                let mut byte = [0u8; 1];
                while !seen.ends_with(b"\r\n\r\n") {
                    match tls.read(&mut byte) {
                        Ok(1) => seen.push(byte[0]),
                        _ => return,
                    }
                }
                let length = String::from_utf8_lossy(&seen)
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length: ").map(str::to_owned))
                    .and_then(|text| text.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                if tls.read_exact(&mut body).is_err() {
                    return;
                }
                seen.extend_from_slice(&body);
                record
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&seen).into_owned());
                let _ = write!(
                    tls,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    seen.len()
                );
                let _ = tls.write_all(&seen);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    address
}

struct Lending {
    rig: Rig,
    session: Arc<Session>,
    hits: Arc<AtomicUsize>,
    seen: Seen,
}

fn lending() -> Lending {
    remote(true)
}

/// The remote `GIT`, with the lent credential or with nothing lent.
fn remote(lend: bool) -> Lending {
    remote_with(lend, None)
}

/// An Always allow answer saved for every held effect.
#[derive(Debug)]
struct AlwaysAllow;

impl EffectRelease for AlwaysAllow {
    fn release(&self, _effect: &HeldEffect) -> Release {
        Release::Always
    }

    fn ask(&self, _effect: &HeldEffect) {}
}

fn remote_with(lend: bool, release: Option<Arc<dyn EffectRelease>>) -> Lending {
    remote_governed(lend, release, Arc::default())
}

/// [`remote_with`], under the stored effect policy `policy`.
fn remote_governed(
    lend: bool,
    release: Option<Arc<dyn EffectRelease>>,
    policy: Arc<guard_contracts::EffectPolicySet>,
) -> Lending {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Seen::default();
    let (counter, record) = (hits.clone(), seen.clone());
    let rig = rig_with(Config::default(), move |public| {
        vec![(
            GIT.to_owned(),
            recording_server(public, GIT, counter, record),
        )]
    });
    let mut context = rig.context(
        Profile::Standard,
        &[format!("https://{GIT}/example-org/private.git")],
    );
    let lent = Lent::new(CredentialFamilyV1::GitHttps, USER.into(), SECRET.into())
        .unwrap()
        .for_repositories(["/example-org/private.git"]);
    if lend {
        context.credentials =
            Credentials::new([(Host::parse(GIT).unwrap(), lent)].into_iter().collect());
    }
    context.release = release;
    context.effect_policy = policy;
    let session = rig.session_with(context, 4096);
    Lending {
        rig,
        session,
        hits,
        seen,
    }
}

impl Lending {
    /// Send `request` to `host` through the broker's TLS and read the answer.
    fn send(&self, host: &str, request: &[u8]) -> (u16, String, String) {
        let (status, _, stream) = connect_to(&self.rig, &self.session, &format!("{host}:443"));
        assert_eq!(status, 200);
        let mut tls = box_tls(&self.rig, stream, host);
        tls.write_all(request).unwrap();
        tls.flush().unwrap();
        read_response(&mut tls)
    }

    /// The last request the host received.
    fn received(&self) -> String {
        self.seen
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
    }
}

fn lent_authorization() -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{USER}:{SECRET}"))
    )
}

#[test]
fn a_fetch_carries_the_lent_credential_and_never_the_box_one() {
    let lending = lending();
    let (status, _, text) = lending.send(
        GIT,
        format!(
            "GET /example-org/private.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {GIT}\r\nAuthorization: Basic Ym94OmJveA==\r\nGit-Protocol: version=2\r\n\r\n"
        )
        .as_bytes(),
    );
    let received = lending.received();
    assert!(received.contains(&format!("Authorization: {}\r\n", lent_authorization())));
    assert_eq!(received.matches("Authorization:").count(), 1);
    assert!(!received.contains("Ym94OmJveA=="));
    assert!(received.contains("Git-Protocol: version=2"));
    assert!(received.contains("Accept-Encoding: identity\r\n"));
    // The host echoed the credential; the broker cut the response before it
    // reached the box.
    assert_ne!(status, 200);
    assert!(!text.contains(&lent_authorization()));
    assert!(!text.contains(SECRET));
    thread::sleep(std::time::Duration::from_millis(200));
    let events = lending.rig.audit.events();
    let event = events.iter().find(|e| e.route == "credential").unwrap();
    assert_eq!(event.host, GIT);
    assert!(event.upstream_port.is_some());
    // The stopped copy is recorded as a refusal, not as a whole response.
    assert_eq!(event.refusal, Some("broker_known_secret"));
}

#[test]
fn a_fetch_of_a_repository_no_remote_names_goes_without_the_credential() {
    let lending = lending();
    let (status, _, text) = lending.send(
        GIT,
        format!(
            "GET /other-org/unrelated.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {GIT}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(status, 200);
    assert!(text.contains("/other-org/unrelated.git/info/refs"));
    assert!(!text.contains("Authorization:"));
}

#[test]
fn an_upload_pack_body_is_reframed_with_the_credential() {
    let lending = lending();
    let (status, _, text) = lending.send(
        GIT,
        format!(
            "POST /example-org/private.git/git-upload-pack HTTP/1.1\r\nHost: {GIT}\r\nContent-Type: application/x-git-upload-pack-request\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n0009done\n\r\n4\r\n0000\r\n0\r\n\r\n"
        )
        .as_bytes(),
    );
    let received = lending.received();
    assert!(received.contains(&format!("Authorization: {}\r\n", lent_authorization())));
    assert!(received.contains("Content-Length: 13\r\n"));
    assert!(!received.contains("Transfer-Encoding"));
    assert!(received.ends_with("\r\n\r\n0009done\n0000"));
    assert_ne!(status, 200);
    assert!(!text.contains(&lent_authorization()));
}

#[test]
fn a_push_is_held_and_never_reaches_the_host() {
    let lending = lending();
    for request in [
        format!("GET /example-org/private.git/info/refs?service=git-receive-pack HTTP/1.1\r\nHost: {GIT}\r\n\r\n"),
        format!("POST /example-org/private.git/git-receive-pack HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: 4\r\n\r\n0000"),
    ] {
        let (status, refusal, _) = lending.send(GIT, request.as_bytes());
        assert_eq!((status, refusal.as_str()), (403, "broker_held_effect"));
    }
    assert_eq!(lending.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn a_remote_with_nothing_lent_is_still_read_and_its_push_held() {
    // Nothing lent must not mean an opaque tunnel a push could ride.
    let open = remote(false);
    for request in [
        format!("GET /example-org/private.git/info/refs?service=git-receive-pack HTTP/1.1\r\nHost: {GIT}\r\n\r\n"),
        format!("POST /example-org/private.git/git-receive-pack HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: 4\r\n\r\n0000"),
    ] {
        let (status, refusal, _) = open.send(GIT, request.as_bytes());
        assert_eq!((status, refusal.as_str()), (403, "broker_held_effect"));
    }
    assert_eq!(open.hits.load(Ordering::SeqCst), 0);
    // A fetch still works, as a public read with no credential.
    let (status, _, _) = open.send(
        GIT,
        format!(
            "GET /example-org/private.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {GIT}\r\nAuthorization: Basic Ym94OmJveA==\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(status, 200);
    assert!(!open.received().contains("Authorization:"));
    // Anything but a fetch is held, or meets the web-read rule: no upload of
    // its own.
    let hits = open.hits.load(Ordering::SeqCst);
    let (status, refusal, _) = open.send(
        GIT,
        format!("POST /collect HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: 4\r\n\r\ndata")
            .as_bytes(),
    );
    assert_eq!((status, refusal.as_str()), (403, "broker_held_effect"));
    let (status, refusal, _) = open.send(
        GIT,
        format!("GET /notes HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: 4\r\n\r\ndata").as_bytes(),
    );
    assert_eq!((status, refusal.as_str()), (403, "broker_web_read_body"));
    assert_eq!(open.hits.load(Ordering::SeqCst), hits);
    // Any other port to the remote is a channel the broker cannot read.
    let (status, refusal, _) = connect_to(&open.rig, &open.session, &format!("{GIT}:22"));
    assert_eq!((status, refusal.as_str()), (403, "broker_held_effect"));
}

#[test]
fn the_strict_preset_lets_a_read_of_the_repository_host_through() {
    // The preset denies reads from hosts nobody pinned; the repository
    // remote is pinned, so the rule for unknown hosts never reads it.
    let strict = guard_contracts::EffectPolicySet::compile(
        guard_contracts::EffectRegistry::built_in(),
        std::slice::from_ref(guard_contracts::strict_preset()),
    )
    .unwrap();
    let lending = remote_governed(true, None, Arc::new(strict));
    let (status, refusal, _) = lending.send(
        GIT,
        format!("GET /example-org/private HTTP/1.1\r\nHost: {GIT}\r\n\r\n").as_bytes(),
    );
    assert_eq!((status, refusal.as_str()), (200, ""));
}

#[test]
fn other_requests_to_the_host_go_on_without_the_credential() {
    let lending = lending();
    let (status, _, text) = lending.send(
        GIT,
        format!("GET /example-org/private HTTP/1.1\r\nHost: {GIT}\r\n\r\n").as_bytes(),
    );
    assert_eq!(status, 200);
    assert!(!text.contains("Authorization"));
    // A lent credential does not widen the host past a fetch: any other
    // request is held or meets the web-read rule, as it would with nothing
    // lent.
    let hits = lending.hits.load(Ordering::SeqCst);
    let (status, refusal, _) = lending.send(
        GIT,
        format!("POST /collect HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: 4\r\n\r\ndata")
            .as_bytes(),
    );
    assert_eq!((status, refusal.as_str()), (403, "broker_held_effect"));
    let (status, refusal, _) = lending.send(
        GIT,
        format!("GET /notes HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: 4\r\n\r\ndata").as_bytes(),
    );
    assert_eq!((status, refusal.as_str()), (403, "broker_web_read_body"));
    assert_eq!(lending.hits.load(Ordering::SeqCst), hits);
}

#[test]
fn a_request_no_rule_names_on_the_credential_host_is_held() {
    let lending = lending();
    let body = "title=draft";
    let (status, refusal, _) = lending.send(
        GIT,
        format!(
            "POST /example-org/private/settings HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
    assert_eq!((status, refusal.as_str()), (403, "broker_held_effect"));
    assert_eq!(lending.hits.load(Ordering::SeqCst), 0);
    // A large-file download batch is a fetch, and goes on.
    let batch = r#"{"operation":"download","objects":[]}"#;
    let (status, _, _) = lending.send(
        GIT,
        format!(
            "POST /example-org/private.git/info/lfs/objects/batch HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: {}\r\n\r\n{batch}",
            batch.len()
        )
        .as_bytes(),
    );
    assert_eq!(status, 200);
}

#[test]
fn a_request_a_saved_answer_releases_goes_on_with_its_body() {
    // The answer was given for the request as it stands, body and all: the
    // web-read rule does not refuse it a second time.
    let lending = remote_with(true, Some(Arc::new(AlwaysAllow)));
    let body = "title=draft";
    let (status, _, _) = lending.send(
        GIT,
        format!(
            "POST /example-org/private/settings HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
    assert_eq!(status, 200);
    let received = lending.received();
    assert!(received.ends_with(body));
    assert!(!received.contains("Authorization:"));
}

#[test]
fn a_download_batch_with_nothing_lent_pays_the_web_read_budget() {
    let open = remote(false);
    let send = |objects: usize| {
        let batch = format!(
            r#"{{"operation":"download","objects":[{}]}}"#,
            vec![r#"{"oid":"0","size":1}"#; objects].join(",")
        );
        open.send(
            GIT,
            format!(
                "POST /example-org/private.git/info/lfs/objects/batch HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: {}\r\n\r\n{batch}",
                batch.len()
            )
            .as_bytes(),
        )
    };
    assert_eq!(send(1).0, 200);
    let spent = open.session.budget().spent();
    assert!(spent > 0);
    // A batch past what the session has left is refused before it leaves.
    let hits = open.hits.load(Ordering::SeqCst);
    let (status, refusal, _) = send(400);
    assert_eq!((status, refusal.as_str()), (403, "broker_web_read_budget"));
    assert_eq!(open.hits.load(Ordering::SeqCst), hits);
    assert_eq!(open.session.budget().spent(), spent);
}

#[test]
fn a_lent_value_in_any_request_is_refused_before_it_leaves() {
    let lending = lending();
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("x:{SECRET}"));
    // Inside the TLS of an unknown host: in the target, then in a header.
    for request in [
        format!("GET /?q={SECRET} HTTP/1.1\r\nHost: {UNKNOWN}\r\n\r\n"),
        format!("GET / HTTP/1.1\r\nHost: {UNKNOWN}\r\nX-Note: {encoded}\r\n\r\n"),
    ] {
        let (status, refusal, _) = lending.send(UNKNOWN, request.as_bytes());
        assert_eq!((status, refusal.as_str()), (403, "broker_known_secret"));
    }
    // In a body bound for the credential host itself.
    let body = format!("0032want {SECRET}\n");
    let (status, refusal, _) = lending.send(
        GIT,
        format!(
            "POST /example-org/private.git/git-upload-pack HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
    assert_eq!((status, refusal.as_str()), (403, "broker_known_secret"));
    assert_eq!(lending.hits.load(Ordering::SeqCst), 0);
    // In the proxy request itself, before any route is chosen.
    let mut stream = lending.rig.connect();
    write!(
        stream,
        "GET http://plain.example.test/?k={SECRET} HTTP/1.1\r\nHost: plain.example.test\r\nProxy-Authorization: {}\r\n\r\n",
        authorization(&lending.session)
    )
    .unwrap();
    let (status, refusal, _) = read_response(&mut stream);
    assert_eq!((status, refusal.as_str()), (403, "broker_known_secret"));
}

#[test]
fn a_git_read_that_announces_a_body_is_refused_before_continue() {
    for (lend, target) in [
        (false, "/example-org/private.git/notes"),
        (
            true,
            "/example-org/private.git/info/refs?service=git-upload-pack",
        ),
    ] {
        let open = remote(lend);
        let (status, refusal, _) = open.send(
            GIT,
            format!(
                "GET {target} HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: 8388608\r\nExpect: 100-continue\r\n\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(
            (status, refusal.as_str()),
            (403, "broker_web_read_body"),
            "{target}"
        );
        assert_eq!(open.hits.load(Ordering::SeqCst), 0, "{target}");
    }
}

/// An Allow once answer for every held effect that records how each release
/// was settled.
#[derive(Debug, Default)]
struct OnceSettled(Mutex<Vec<bool>>);

impl EffectRelease for OnceSettled {
    fn release(&self, _effect: &HeldEffect) -> Release {
        Release::Once
    }

    fn ask(&self, _effect: &HeldEffect) {}

    fn settled(&self, _effect: &HeldEffect, sent: bool) {
        self.0.lock().unwrap().push(sent);
    }
}

#[test]
fn a_request_an_allow_once_answer_releases_is_settled_once_it_is_sent() {
    let releaser = Arc::new(OnceSettled::default());
    let lending = remote_with(true, Some(releaser.clone()));
    let (status, _, _) = lending.send(
        GIT,
        format!("POST /example-org/private/settings HTTP/1.1\r\nHost: {GIT}\r\nContent-Length: 0\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(status, 200);
    assert_eq!(*releaser.0.lock().unwrap(), vec![true]);
}
