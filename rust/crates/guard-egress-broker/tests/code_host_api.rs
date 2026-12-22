//! The code-host API family end to end (GSB-T083): the box's CLI sends a
//! placeholder token; the broker removes it from every request, lends the
//! real token only to a routine request on a repository in scope, holds
//! every other write, and learns a repository's node id from the code
//! host's own answer so a pull request created by node id goes through.

mod rig;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use guard_contracts::CredentialFamilyV1;
use guard_egress_broker::code_host::Scope;
use guard_egress_broker::{Authority, Config, Credentials, Host, Lent, Profile, Session};
use rig::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const API: &str = "api.code.example.test";
const USER: &str = "example-user";
const SECRET: &str = "synthetic-api-secret-value";
const PLACEHOLDER: &str = "synthetic-box-placeholder";
/// What the upstream echoes in place of the lent value it received.
const RECEIVED: &str = "<lent value received>";
const OWNER: &str = "example-owner";
const REPO: &str = "example-repo";
const NODE: &str = "R_kgDOExample01";

/// Answers a repository read with the repository's node id (chunked), and
/// anything else with the head and body it received.
fn api_server(public: &Authority, hits: Arc<AtomicUsize>) -> SocketAddr {
    let leaf = public.leaf(&Host::parse(API).unwrap()).unwrap();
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
                if String::from_utf8_lossy(&body).contains("query RepositoryInfo") {
                    let json = format!(r#"{{"data":{{"repository":{{"id":"{NODE}"}}}}}}"#);
                    let (first, second) = json.split_at(10);
                    let _ = write!(
                        tls,
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{first}\r\n{:x}\r\n{second}\r\n0\r\n\r\n",
                        first.len(),
                        second.len()
                    );
                } else {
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
                }
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    address
}

struct Api {
    rig: Rig,
    session: Arc<Session>,
    hits: Arc<AtomicUsize>,
}

fn api() -> Api {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let rig = rig_with(Config::default(), move |public| {
        vec![(API.to_owned(), api_server(public, counter))]
    });
    let mut context = rig.context(
        Profile::Standard,
        &[format!("https://{API}/{OWNER}/{REPO}.git")],
    );
    let lent = Lent::new(CredentialFamilyV1::CodeHostApi, USER.into(), SECRET.into()).unwrap();
    let mut scope = Scope::default();
    scope.add(OWNER, REPO, None);
    context.credentials =
        Credentials::new([(Host::parse(API).unwrap(), lent)].into_iter().collect())
            .with_scope(scope);
    let session = rig.session_with(context, 4096);
    Api { rig, session, hits }
}

impl Api {
    fn send(&self, method: &str, target: &str, body: &str) -> (u16, String) {
        let (status, _, stream) = connect_to(&self.rig, &self.session, &format!("{API}:443"));
        assert_eq!(status, 200);
        let mut tls = box_tls(&self.rig, stream, API);
        write!(
            tls,
            "{method} {target} HTTP/1.1\r\nHost: {API}\r\nAuthorization: token {PLACEHOLDER}\r\nAccept-Encoding: gzip\r\nContent-Length: {}\r\n\r\n{body}",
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

fn graphql(query: &str, variables: &str) -> String {
    format!(
        r#"{{"query":{},"variables":{variables}}}"#,
        serde_json::json!(query)
    )
}

#[test]
fn a_routine_read_carries_the_token_and_never_the_placeholder() {
    let api = api();
    let (status, text) = api.send("GET", &format!("/repos/{OWNER}/{REPO}/pulls"), "");
    assert_eq!(status, 200);
    assert!(text.contains(&format!("Authorization: Bearer {RECEIVED}\r\n")));
    assert_eq!(text.matches("Authorization:").count(), 1);
    assert!(!text.contains(PLACEHOLDER));
}

#[test]
fn a_read_outside_the_scope_goes_on_with_no_credential() {
    let api = api();
    let (status, text) = api.send("GET", "/repos/another-owner/another-repo", "");
    assert_eq!(status, 200);
    assert!(!text.contains("Authorization:"));
    assert!(!text.contains(PLACEHOLDER));
}

#[test]
fn a_merge_and_a_settings_change_are_held_before_the_code_host() {
    let api = api();
    for (method, target, body) in [
        ("PUT", format!("/repos/{OWNER}/{REPO}/pulls/1/merge"), "{}"),
        (
            "PATCH",
            format!("/repos/{OWNER}/{REPO}"),
            r#"{"private":false}"#,
        ),
        ("DELETE", format!("/repos/{OWNER}/{REPO}"), ""),
        (
            "POST",
            "/repos/another-owner/another-repo/pulls".to_owned(),
            "{}",
        ),
    ] {
        let (status, _) = api.send(method, &target, body);
        assert_eq!(status, 403, "{method} {target}");
    }
    assert_eq!(api.hits(), 0);
}

#[test]
fn a_pull_request_by_node_id_goes_through_once_the_code_host_named_the_node() {
    let api = api();
    let create = graphql(
        "mutation PullRequestCreate($input: CreatePullRequestInput!) { createPullRequest(input: $input) { pullRequest { url } } }",
        &format!(r#"{{"input":{{"repositoryId":"{NODE}","baseRefName":"main","headRefName":"topic","title":"t"}}}}"#),
    );
    assert_eq!(api.send("POST", "/graphql", &create).0, 403);
    assert_eq!(api.hits(), 0);

    let read = graphql(
        "query RepositoryInfo($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { id } }",
        &format!(r#"{{"owner":"{OWNER}","name":"{REPO}"}}"#),
    );
    let (status, text) = api.send("POST", "/graphql", &read);
    assert_eq!(status, 200);
    assert!(text.contains(NODE), "the box gets the answer unchanged");

    let (status, text) = api.send("POST", "/graphql", &create);
    assert_eq!(status, 200);
    assert!(text.contains(&format!("Authorization: Bearer {RECEIVED}\r\n")));
    assert!(
        text.contains("Accept-Encoding: identity\r\n") && !text.contains("gzip"),
        "a lent request asks for identity so its response can be screened"
    );
}
