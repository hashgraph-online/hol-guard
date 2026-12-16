//! Package verdicts at fetch time, end to end (GSB-T180, T184): an install
//! in the box downloads through the broker, which hands on a pinned or
//! cleared artifact, holds an unknown one, blocks a bad one, and never
//! lets a held or blocked artifact's bytes reach the box.

mod rig;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;

use guard_egress_broker::pins::PinInputs;
use guard_egress_broker::registry_verdict::{
    Artifact, Ecosystem, Integrity, Packages, Verdict, DEFAULT_MIN_RELEASE_AGE,
};
use guard_egress_broker::{Authority, Config, Context, Credentials, Host, Pins, Profile};
use rig::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const REGISTRY: &str = "registry.example.test";
const TARBALL: &[u8] = b"synthetic package tarball bytes";
const METADATA: &str = "{\"name\":\"example-widget\"}";

/// Serves the tarball for any `.tgz` path and a package document for any
/// other, and records each request head it receives.
fn registry_server(public: &Authority, seen: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    let leaf = public.leaf(&Host::parse(REGISTRY).unwrap()).unwrap();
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
                let body: &[u8] = if head.lines().next().unwrap_or_default().contains(".tgz") {
                    TARBALL
                } else {
                    METADATA.as_bytes()
                };
                seen.lock().unwrap().push(head);
                let _ = write!(
                    tls,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(body);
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
        vec![(REGISTRY.to_owned(), registry_server(public, served))]
    });
    Setup { rig, seen }
}

fn widget(version: &str) -> Artifact {
    Artifact {
        ecosystem: Ecosystem::Npm,
        name: "example-widget".into(),
        version: version.into(),
    }
}

fn context(packages: Packages) -> (Context, Arc<Packages>) {
    let packages = Arc::new(packages);
    let context = Context {
        profile: Profile::Standard,
        pins: Pins::derive(&PinInputs {
            user_registries: vec![format!("https://{REGISTRY}/")],
            ..PinInputs::default()
        }),
        credentials: Credentials::default(),
        reserved_ports: Default::default(),
        outbox: None,
        packages: Some(packages.clone()),
    };
    (context, packages)
}

/// One request through the broker: status, refusal code, body.
fn request(setup: &Setup, context: Context, line: &str) -> (u16, String, Vec<u8>) {
    request_with(setup, context, line, "")
}

/// One request with extra header lines, each ending in CRLF.
fn request_with(
    setup: &Setup,
    context: Context,
    line: &str,
    extra: &str,
) -> (u16, String, Vec<u8>) {
    let session = setup.rig.session_with(context, 64 * 1024);
    let (status, _, stream) = connect_to(&setup.rig, &session, &format!("{REGISTRY}:443"));
    assert_eq!(status, 200);
    let mut tls = box_tls(&setup.rig, stream, REGISTRY);
    write!(
        tls,
        "{line} HTTP/1.1\r\nHost: {REGISTRY}\r\nAccept-Encoding: gzip\r\n{extra}\r\n"
    )
    .unwrap();
    tls.flush().unwrap();
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response);
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    let head = String::from_utf8_lossy(&response[..split]).into_owned();
    let status = head[9..12].parse().unwrap();
    let refusal = head
        .lines()
        .find_map(|line| line.strip_prefix("X-Guard-Refusal: "))
        .unwrap_or_default()
        .to_owned();
    (status, refusal, response[split + 4..].to_vec())
}

const TGZ: &str = "GET /example-widget/-/example-widget-1.0.0.tgz";

#[test]
fn a_lockfile_pinned_artifact_with_matching_integrity_is_handed_on() {
    let setup = setup();
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.pin(widget("1.0.0"), Integrity::of(TARBALL).sha512);
    let (context, packages) = context(packages);
    let (status, refusal, body) = request(&setup, context, TGZ);
    assert_eq!((status, refusal.as_str()), (200, ""));
    assert_eq!(body, TARBALL);
    assert!(packages.holds().is_empty());
    // The artifact was asked for with no content coding, so the bytes
    // hashed are the bytes the lockfile names.
    let seen = setup.seen.lock().unwrap();
    assert!(seen[0].contains("Accept-Encoding: identity"));
    assert!(!seen[0].contains("gzip"));
}

#[test]
fn an_unknown_artifact_is_held_and_none_of_it_reaches_the_box() {
    let setup = setup();
    let (context, packages) = context(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    let (status, refusal, body) = request(&setup, context.clone(), TGZ);
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert!(!body.windows(TARBALL.len()).any(|window| window == TARBALL));
    let again = request(&setup, context, TGZ);
    assert_eq!(again.0, 403);
    // One hold per artifact, however many installs ask.
    assert_eq!(packages.holds().len(), 1);
    assert_eq!(packages.holds()[0].0, widget("1.0.0"));
    let event = setup.rig.audit.wait_for("registry");
    assert_eq!(event.effect, Some("package-held"));
}

#[test]
fn a_bad_verdict_is_blocked() {
    let setup = setup();
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.verdict(
        widget("1.0.0"),
        Verdict::Bad {
            reason: "malicious".into(),
        },
    );
    let (context, _) = context(packages);
    let (status, refusal, body) = request(&setup, context, TGZ);
    assert_eq!((status, refusal.as_str()), (403, "broker_package_blocked"));
    assert!(!body.windows(TARBALL.len()).any(|window| window == TARBALL));
}

#[test]
fn package_documents_pass_and_writes_are_refused() {
    let setup = setup();
    let (context, _) = context(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    let (status, _, body) = request(&setup, context.clone(), "GET /example-widget");
    assert_eq!(status, 200);
    assert_eq!(body, METADATA.as_bytes());
    let (status, refusal, _) = request(&setup, context, "PUT /example-widget");
    assert_eq!((status, refusal.as_str()), (403, "broker_registry_write"));
}

#[test]
fn a_range_request_still_fetches_and_judges_the_whole_artifact() {
    let setup = setup();
    let (context, packages) = context(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    let (status, refusal, body) = request_with(
        &setup,
        context,
        TGZ,
        "Range: bytes=0-3\r\nIf-Range: \"x\"\r\n",
    );
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert!(!body.windows(4).any(|window| window == &TARBALL[..4]));
    assert_eq!(packages.holds().len(), 1);
    let seen = setup.seen.lock().unwrap();
    assert!(!seen[0].to_ascii_lowercase().contains("range"));
}

#[test]
fn an_artifact_below_a_path_prefix_is_judged() {
    let setup = setup();
    let (context, packages) = context(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    let line = "GET /npm/private/example-widget/-/example-widget-1.0.0.tgz";
    let (status, refusal, _) = request(&setup, context, line);
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert_eq!(packages.holds()[0].0, widget("1.0.0"));
}

#[test]
fn an_archive_path_that_names_no_artifact_never_leaves_the_box() {
    let setup = setup();
    let (context, _) = context(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    let (status, refusal, _) = request(&setup, context, "GET /files/odd-name.tgz");
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert!(setup.seen.lock().unwrap().is_empty());
}

#[test]
fn a_registry_that_is_also_the_repository_remote_still_judges_downloads() {
    let setup = setup();
    let packages = Arc::new(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    let context = Context {
        profile: Profile::Standard,
        pins: Pins::derive(&PinInputs {
            remotes: vec![format!("https://{REGISTRY}/example-org/widget.git")],
            user_registries: vec![format!("https://{REGISTRY}/")],
            ..PinInputs::default()
        }),
        credentials: Credentials::default(),
        reserved_ports: Default::default(),
        outbox: None,
        packages: Some(packages.clone()),
    };
    let (status, refusal, body) = request(&setup, context, TGZ);
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert!(!body.windows(TARBALL.len()).any(|window| window == TARBALL));
    assert_eq!(packages.holds().len(), 1);
}
