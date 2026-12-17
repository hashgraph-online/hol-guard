//! The cluster API family end to end (GSB-T221, GSB-T225): the box's client
//! sends a placeholder token to the cluster's server through the broker.
//! The broker lends the person's token to a read of the API, holds a secrets
//! read and an exec before the server sees them, and reaches only a server
//! the cluster's own authority vouches for.
//!
//! The Gauntlet cannot stage this pair: the broker lends to a cluster server
//! only by host name and never on a local address, and the fixture has no
//! named host that resolves to a stand-in server. The rig's resolver does.

mod rig;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use guard_egress_broker::{
    Authority, Cluster, ClusterAuthentication, Config, Credentials, Host, Profile, Session,
};
use rig::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const SERVER: &str = "cluster.example.test";
const PORT: u16 = 6443;
const TOKEN: &str = "synthetic-cluster-token-value";
const PLACEHOLDER: &str = "synthetic-box-cluster-placeholder";

/// Answers each request with what it saw of the credential, never the value:
/// the broker stops an answer that carries a lent value.
fn cluster_server(public: &Authority, served: Arc<AtomicUsize>) -> SocketAddr {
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
            let served = served.clone();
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
                served.fetch_add(1, Ordering::SeqCst);
                let head = String::from_utf8_lossy(&seen);
                let lent = head.contains(&format!("Bearer {TOKEN}\r\n"));
                let placeholder = head.contains(PLACEHOLDER);
                let body = format!("lent={lent} placeholder={placeholder}");
                let _ = write!(
                    tls,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.flush();
            });
        }
    });
    address
}

struct Api {
    rig: Rig,
    session: Arc<Session>,
    served: Arc<AtomicUsize>,
}

/// A rig whose cluster server is signed by the rig's public authority. The
/// person's configuration names `authority` for the cluster: the public one
/// when `trusted`, otherwise one that signed nothing.
fn api(trusted: bool) -> Api {
    let served = Arc::new(AtomicUsize::new(0));
    let counter = served.clone();
    let mut public_pem = String::new();
    let rig = rig_with(Config::default(), |public| {
        public_pem = public.certificate_pem();
        vec![(SERVER.to_owned(), cluster_server(public, counter))]
    });
    let authority = if trusted {
        public_pem
    } else {
        Authority::generate().unwrap().certificate_pem()
    };
    let cluster = Cluster::new(
        SERVER,
        PORT,
        authority.as_bytes(),
        ClusterAuthentication::Token(TOKEN.to_owned()),
    )
    .unwrap();
    let mut context = rig.context(Profile::Standard, &[]);
    context.credentials = Credentials::new(BTreeMap::new()).with_cluster(cluster);
    let session = rig.session_with(context, 4096);
    Api {
        rig,
        session,
        served,
    }
}

impl Api {
    fn send(&self, method: &str, target: &str) -> (u16, String) {
        let (status, _, stream) = connect_to(&self.rig, &self.session, &format!("{SERVER}:{PORT}"));
        assert_eq!(status, 200);
        let mut tls = box_tls(&self.rig, stream, SERVER);
        write!(
            tls,
            "{method} {target} HTTP/1.1\r\nHost: {SERVER}:{PORT}\r\nAuthorization: Bearer {PLACEHOLDER}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        tls.flush().unwrap();
        let (status, _, text) = read_response(&mut tls);
        (status, text)
    }

    fn served(&self) -> usize {
        self.served.load(Ordering::SeqCst)
    }
}

#[test]
fn a_read_of_the_api_carries_the_token_and_never_the_placeholder() {
    let api = api(true);
    let (status, text) = api.send("GET", "/api/v1/namespaces/default/pods");
    assert_eq!(status, 200, "{text}");
    assert!(text.ends_with("lent=true placeholder=false"), "{text}");
    assert_eq!(api.served(), 1);
    api.rig.audit.wait_for("credential");
    // The record written when the connection ends names the effect; the one
    // written before the broker reaches the server carries a phase.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let event = loop {
        let closed = api
            .rig
            .audit
            .events()
            .into_iter()
            .find(|e| e.route == "credential" && e.phase.is_none());
        match closed {
            Some(event) => break event,
            None if std::time::Instant::now() < deadline => {
                thread::sleep(std::time::Duration::from_millis(20))
            }
            None => panic!("no closing credential record"),
        }
    };
    assert_eq!((event.host.as_str(), event.port), (SERVER, PORT));
    assert_eq!(event.effect, Some("cluster.api.read"));
    assert!(event.refusal.is_none());
}

#[test]
fn a_secrets_read_and_an_exec_are_held_before_the_server() {
    let api = api(true);
    for (method, target) in [
        ("GET", "/api/v1/namespaces/default/secrets/example"),
        (
            "POST",
            "/api/v1/namespaces/default/pods/example/exec?command=sh",
        ),
        ("DELETE", "/api/v1/namespaces/default/pods/example"),
    ] {
        let (status, text) = api.send(method, target);
        assert_eq!(status, 403, "{method} {target}");
        assert!(!text.contains("lent="), "{method} {target}");
    }
    assert_eq!(api.served(), 0);
}

#[test]
fn a_server_the_cluster_authority_does_not_vouch_for_gets_no_request() {
    let api = api(false);
    let (status, text) = api.send("GET", "/api/v1/namespaces/default/pods");
    assert_ne!(status, 200, "{text}");
    assert!(!text.contains("lent="));
    assert_eq!(api.served(), 0);
}
