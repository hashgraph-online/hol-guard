//! What the package verdict tests share: a registry stand-in on loopback
//! that serves one synthetic tarball and package documents, and the helpers
//! that send one request through the broker's registry path.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::rig::*;
use guard_egress_broker::pins::PinInputs;
use guard_egress_broker::registry_verdict::{Artifact, Ecosystem, Integrity, Packages};
use guard_egress_broker::{Authority, Config, Context, Credentials, Host, Pins, Profile};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

pub const REGISTRY: &str = "registry.example.test";
pub const TARBALL: &[u8] = b"synthetic package tarball bytes";
pub const METADATA: &str = "{\"name\":\"example-widget\"}";

/// Serves the tarball for any `.tgz` path and a package document for any
/// other, and records each request head it receives. Version 4.0.4 is a
/// miss, 3.0.2 a redirect and 1.0.1 a switch of protocols, each carrying
/// the tarball's bytes.
pub fn registry_server(public: &Authority, seen: Arc<Mutex<Vec<String>>>) -> SocketAddr {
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
    // The package documents of an old package and of one dated in the future.
    let aged = packument("aged-widget", "2020-01-01T00:00:00.000Z");
    let fresh = packument("fresh-widget", "2099-01-01T00:00:00.000Z");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let (config, seen) = (config.clone(), seen.clone());
            let (aged, fresh) = (aged.clone(), fresh.clone());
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
                // A document at `/echo` repeats the request's authorization.
                let echoed = head
                    .lines()
                    .find_map(|line| line.strip_prefix("Authorization: "))
                    .unwrap_or_default()
                    .as_bytes()
                    .to_vec();
                let first_line = head.lines().next().unwrap_or_default();
                let body: &[u8] = if first_line.contains(".tgz") {
                    TARBALL
                } else if first_line.starts_with("GET /echo ") {
                    &echoed
                } else if first_line.starts_with("GET /aged-widget ") {
                    aged.as_bytes()
                } else if first_line.starts_with("GET /fresh-widget ") {
                    fresh.as_bytes()
                } else {
                    METADATA.as_bytes()
                };
                let first = head.lines().next().unwrap_or_default().to_owned();
                seen.lock().unwrap().push(head);
                let status = if first.contains("-4.0.4.tgz") {
                    "404 Not Found"
                } else if first.contains("-3.0.2.tgz") {
                    "302 Found\r\nLocation: https://mirror.example.test/widget.tgz"
                } else if first.contains("-1.0.1.tgz") {
                    "101 Switching Protocols\r\nUpgrade: example"
                } else {
                    "200 OK"
                };
                let _ = write!(
                    tls,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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

/// A package document that dates version 1.0.0 and the package at `when` and
/// lists the integrity of the tarball every `.tgz` path serves.
pub fn packument(name: &str, when: &str) -> String {
    format!(
        "{{\"name\":\"{name}\",\"time\":{{\"created\":\"{when}\",\"1.0.0\":\"{when}\"}},\
         \"versions\":{{\"1.0.0\":{{\"dist\":{{\"integrity\":\"{}\"}}}}}}}}",
        Integrity::of(TARBALL).sha512
    )
}

pub struct Setup {
    pub rig: Rig,
    pub seen: Arc<Mutex<Vec<String>>>,
}

pub fn setup() -> Setup {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let served = seen.clone();
    let rig = rig_with(Config::default(), move |public| {
        vec![(REGISTRY.to_owned(), registry_server(public, served))]
    });
    Setup { rig, seen }
}

pub fn widget(version: &str) -> Artifact {
    Artifact {
        ecosystem: Ecosystem::Npm,
        name: "example-widget".into(),
        version: version.into(),
    }
}

pub fn context(packages: Packages) -> (Context, Arc<Packages>) {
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
        exchanges: Default::default(),
        packs: Default::default(),
        release: None,
        effect_policy: Default::default(),
    };
    (context, packages)
}

/// One request through the broker: status, refusal code, body.
pub fn request(setup: &Setup, context: Context, line: &str) -> (u16, String, Vec<u8>) {
    request_with(setup, context, line, "")
}

/// One request with extra header lines, each ending in CRLF.
pub fn request_with(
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

pub const TGZ: &str = "GET /example-widget/-/example-widget-1.0.0.tgz";
