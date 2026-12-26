//! The cloud CLI family end to end (GSB-T221, GSB-T225): the box's CLI signs
//! with a placeholder key pair and sends the request to the provider's API
//! through the broker. The broker signs a read again with the person's key
//! pair, holds a write before the provider sees it, and lends nothing to a
//! host that is not the provider's API.
//!
//! The Gauntlet cannot stage this pair: a script that signs a cloud request
//! has to name the key pair's variables and the signature header, and a
//! brokered script whose source names a credential word keeps its review by
//! design (`script_content/brokered.rs`). The rig's resolver gives the
//! provider's API name a stand-in server instead.

mod rig;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use guard_egress_broker::{Authority, Config, Credentials, Event, Host, Lent, Profile, Session};
use rig::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const API: &str = "ec2.us-east-1.amazonaws.com";
const OTHER: &str = "files.example.test";
const KEY_ID: &str = "SYNTHETICKEYID000001";
const SIGNING: &str = "synthetic-signing-value-0001";
const PLACEHOLDER_ID: &str = "GUARDPLACEHOLDERKEYID";

/// Answers each request with what it saw of the key pair, never the value:
/// the broker stops an answer that carries a lent value.
fn provider(public: &Authority, name: &str, served: Arc<AtomicUsize>) -> SocketAddr {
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
                let lent = head.contains(&format!("Credential={KEY_ID}/"));
                let placeholder = head.contains(PLACEHOLDER_ID);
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

struct Cloud {
    rig: Rig,
    session: Arc<Session>,
    served: Arc<AtomicUsize>,
}

fn cloud() -> Cloud {
    let served = Arc::new(AtomicUsize::new(0));
    let (api, other) = (served.clone(), served.clone());
    let rig = rig_with(Config::default(), |public| {
        vec![
            (API.to_owned(), provider(public, API, api)),
            (OTHER.to_owned(), provider(public, OTHER, other)),
        ]
    });
    let pair = Lent::signing(KEY_ID.to_owned(), SIGNING.to_owned(), None).unwrap();
    let mut context = rig.context(Profile::Standard, &[]);
    context.credentials = Credentials::new(BTreeMap::new()).with_cloud(pair);
    let session = rig.session_with(context, 4096);
    Cloud {
        rig,
        session,
        served,
    }
}

impl Cloud {
    /// A request the box's CLI signed with its placeholder pair.
    fn send(&self, host: &str, method: &str, target: &str, body: &str) -> (u16, String) {
        let (status, _, stream) = connect_to(&self.rig, &self.session, &format!("{host}:443"));
        assert_eq!(status, 200);
        let mut tls = box_tls(&self.rig, stream, host);
        let service = host.split('.').next().unwrap();
        let form = if method == "POST" {
            "Content-Type: application/x-www-form-urlencoded\r\n"
        } else {
            ""
        };
        write!(
            tls,
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\nX-Amz-Date: 20260101T000000Z\r\n\
             Authorization: AWS4-HMAC-SHA256 Credential={PLACEHOLDER_ID}/20260101/us-east-1/{service}/aws4_request, \
             SignedHeaders=host;x-amz-date, Signature=00\r\n\
             {form}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        tls.flush().unwrap();
        let (status, _, text) = read_response(&mut tls);
        (status, text)
    }

    fn served(&self) -> usize {
        self.served.load(Ordering::SeqCst)
    }

    /// The record written when a connection on `route` ends.
    fn closed(&self, route: &str) -> Event {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let closed = self
                .rig
                .audit
                .events()
                .into_iter()
                .find(|e| e.route == route && e.phase.is_none());
            match closed {
                Some(event) => return event,
                None if std::time::Instant::now() < deadline => {
                    thread::sleep(std::time::Duration::from_millis(20))
                }
                None => panic!("no closing {route} record"),
            }
        }
    }
}

#[test]
fn a_read_is_signed_again_with_the_key_pair_and_never_the_placeholder() {
    let cloud = cloud();
    let (status, text) = cloud.send(
        API,
        "GET",
        "/?Action=DescribeRegions&Version=2016-11-15",
        "",
    );
    assert_eq!(status, 200, "{text}");
    assert!(text.ends_with("lent=true placeholder=false"), "{text}");
    assert_eq!(cloud.served(), 1);
    let event = cloud.closed("credential");
    // The audit log names a host the person never pinned only by digest.
    assert_eq!(event.port, 443);
    assert_eq!(event.effect, Some("cloud.api.read"));
    assert!(event.refusal.is_none());
}

#[test]
fn a_write_is_held_before_the_provider() {
    let cloud = cloud();
    let (status, text) = cloud.send(
        API,
        "POST",
        "/",
        "Action=RunInstances&Version=2016-11-15&ImageId=ami-00000000&MinCount=1&MaxCount=1",
    );
    assert_eq!(status, 403, "{text}");
    assert!(!text.contains("lent="), "{text}");
    assert_eq!(cloud.served(), 0);
    let event = cloud.closed("deny");
    // The audit log names a host the person never pinned only by digest.
    assert_eq!(event.port, 443);
    assert_ne!(event.effect, Some("cloud.api.read"));
}

#[test]
fn a_host_that_is_not_the_providers_api_gets_no_key_pair() {
    let cloud = cloud();
    let (_, text) = cloud.send(OTHER, "GET", "/?Action=DescribeRegions", "");
    assert!(!text.contains("lent=true"), "{text}");
}
