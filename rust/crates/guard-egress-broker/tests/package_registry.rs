//! The package registry family end to end (GSB-T084): npm in the box sends a
//! placeholder token; the broker removes it from every request, lends the
//! real token to a package read under the configured registry path, sends
//! an audit with no credential, and holds a publish before the registry.

mod rig;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use guard_contracts::CredentialFamilyV1;
use guard_egress_broker::registry_verdict::{Packages, DEFAULT_MIN_RELEASE_AGE};
use guard_egress_broker::{Authority, Config, Credentials, Host, Lent, Profile, Session};
use rig::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const REGISTRY: &str = "registry.packages.example.test";
const PREFIX: &str = "/npm/private/";
const SECRET: &str = "synthetic-registry-token-value";
const PLACEHOLDER: &str = "synthetic-box-placeholder";
/// What the upstream echoes in place of the lent value it received.
const RECEIVED: &str = "<lent value received>";

/// Answers every request with the head and body it received.
fn registry_server(public: &Authority, hits: Arc<AtomicUsize>) -> SocketAddr {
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
            hits.fetch_add(1, Ordering::SeqCst);
            let config = config.clone();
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
                // The broker stops a response that carries a lent value, so
                // the upstream names what it received instead of echoing it.
                let seen = String::from_utf8_lossy(&seen)
                    .replace(SECRET, RECEIVED)
                    .into_bytes();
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

struct Registry {
    rig: Rig,
    session: Arc<Session>,
    hits: Arc<AtomicUsize>,
}

fn registry() -> Registry {
    registry_judging(None)
}

/// The lent registry, with package downloads judged when `packages` is set.
fn registry_judging(packages: Option<Arc<Packages>>) -> Registry {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let rig = rig_with(Config::default(), move |public| {
        vec![(REGISTRY.to_owned(), registry_server(public, counter))]
    });
    let mut context = rig.context(Profile::Standard, &[format!("https://{REGISTRY}{PREFIX}")]);
    let lent = Lent::token(CredentialFamilyV1::PackageRegistry, SECRET.into())
        .and_then(|lent| lent.under(PREFIX))
        .unwrap();
    context.credentials = Credentials::new(
        [(Host::parse(REGISTRY).unwrap(), lent)]
            .into_iter()
            .collect(),
    );
    context.packages = packages;
    let session = rig.session_with(context, 4096);
    Registry { rig, session, hits }
}

impl Registry {
    fn send(&self, method: &str, target: &str, body: &str) -> (u16, String) {
        let (status, _, stream) = connect_to(&self.rig, &self.session, &format!("{REGISTRY}:443"));
        assert_eq!(status, 200);
        let mut tls = box_tls(&self.rig, stream, REGISTRY);
        write!(
            tls,
            "{method} {target} HTTP/1.1\r\nHost: {REGISTRY}\r\nAuthorization: Bearer {PLACEHOLDER}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        tls.flush().unwrap();
        let (status, _, text) = read_response(&mut tls);
        (status, text)
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

#[test]
fn a_package_read_carries_the_token_and_never_the_placeholder() {
    let registry = registry();
    for target in [
        "/npm/private/@example-org%2fwidgets",
        "/npm/private/@example-org/widgets/-/widgets-1.0.0.tgz",
    ] {
        let (status, text) = registry.send("GET", target, "");
        assert_eq!(status, 200, "{target}");
        assert!(text.contains(&format!("Authorization: Bearer {RECEIVED}\r\n")));
        assert_eq!(text.matches("Authorization:").count(), 1);
        assert!(!text.contains(PLACEHOLDER));
    }
}

#[test]
fn a_read_outside_the_registry_path_and_an_audit_go_on_with_no_credential() {
    let registry = registry();
    for (method, target, body) in [
        ("GET", "/npm/other/widgets", ""),
        ("GET", "/npm/private/-/whoami", ""),
        (
            "POST",
            "/npm/private/-/npm/v1/security/advisories/bulk",
            "{}",
        ),
    ] {
        let (status, text) = registry.send(method, target, body);
        assert_eq!(status, 200, "{method} {target}");
        assert!(!text.contains("Authorization:"), "{method} {target}");
        assert!(!text.contains(PLACEHOLDER));
    }
}

#[test]
fn a_publish_and_a_tag_change_are_held_before_the_registry() {
    let registry = registry();
    for (method, target, body) in [
        ("PUT", "/npm/private/@example-org%2fwidgets", "{}"),
        ("DELETE", "/npm/private/widgets/-rev/1-abc", ""),
        (
            "PUT",
            "/npm/private/-/package/widgets/dist-tags/latest",
            "\"1.0.0\"",
        ),
        ("POST", "/npm/private/-/v1/login", "{}"),
    ] {
        let (status, _) = registry.send(method, target, body);
        assert_eq!(status, 403, "{method} {target}");
    }
    assert_eq!(registry.hits(), 0);
}

#[test]
fn a_request_that_carries_the_token_is_refused() {
    let registry = registry();
    let (status, _) = registry.send("POST", "/npm/private/-/npm/v1/security/audits", SECRET);
    assert_eq!(status, 403);
    assert_eq!(registry.hits(), 0);
}

#[test]
fn a_lent_package_read_sends_no_body_upstream() {
    let registry = registry();
    for target in [
        "/npm/private/@example-org%2fwidgets",
        "/npm/private/@example-org/widgets/-/widgets-1.0.0.tgz",
    ] {
        let (status, _) = registry.send("GET", target, "notes");
        assert_eq!(status, 403, "{target}");
    }
    assert_eq!(registry.hits(), 0);
    let (status, _) = registry.send("GET", "/npm/private/@example-org%2fwidgets", "");
    assert_eq!(status, 200);
}

#[test]
fn a_download_from_a_lent_registry_is_still_judged() {
    let packages = Arc::new(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    let registry = registry_judging(Some(packages.clone()));
    // The package document still goes through the credential route.
    let (status, text) = registry.send("GET", "/npm/private/@example-org%2fwidgets", "");
    assert_eq!(status, 200);
    assert!(text.contains(&format!("Authorization: Bearer {RECEIVED}\r\n")));
    // A tarball no lockfile pins and no verdict clears is fetched with the
    // lent token, then held: none of it reaches the box.
    let target = "/npm/private/@example-org/widgets/-/widgets-1.0.0.tgz";
    let (status, text) = registry.send("GET", target, "");
    assert_eq!(status, 403);
    assert!(!text.contains(RECEIVED));
    assert_eq!(registry.hits(), 2);
    assert_eq!(packages.holds().len(), 1);
    assert_eq!(packages.holds()[0].0.name, "@example-org/widgets");
}
