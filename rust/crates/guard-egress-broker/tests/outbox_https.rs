//! The git outbox in front of a code host (GSB-T092): a routine push is
//! replayed with the lent credential, and a push to a repository the
//! workspace does not use is held. The code host is `git http-backend`
//! behind a TLS stand-in on the loopback interface.

mod outbox_kit;
mod rig;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use guard_contracts::CredentialFamilyV1;
use guard_egress_broker::{
    Authority, Config, Credentials, Host, Lent, Outbox, OutboxConfig, PinnedRemote, Profile,
};
use outbox_kit::*;
use rig::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

/// An HTTPS stand-in that runs `git http-backend` over repositories under
/// `root` and records the `Authorization` each request carried.
fn backend_server(
    public: &Authority,
    name: &str,
    root: PathBuf,
    seen: Arc<Mutex<Vec<(String, String)>>>,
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
            let (config, root, seen) = (config.clone(), root.clone(), seen.clone());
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
                let mut lines = head.lines();
                let mut request = lines.next().unwrap().split(' ');
                let (method, target) = (request.next().unwrap(), request.next().unwrap());
                let headers: Vec<(String, String)> = lines
                    .filter_map(|l| l.split_once(':'))
                    .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
                    .collect();
                let header = |name: &str| {
                    headers
                        .iter()
                        .find(|(n, _)| n == name)
                        .map(|(_, v)| v.clone())
                };
                let length: usize = header("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                if tls.read_exact(&mut body).is_err() {
                    return;
                }
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                seen.lock().unwrap().push((
                    format!("{method} {path}"),
                    header("authorization").unwrap_or_default(),
                ));
                let mut child = Command::new("git")
                    .arg("http-backend")
                    .env_clear()
                    .envs(std::env::var_os("SystemRoot").map(|folder| ("SystemRoot", folder)))
                    .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                    .env("GIT_PROJECT_ROOT", &root)
                    .env("GIT_HTTP_EXPORT_ALL", "1")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("REQUEST_METHOD", method)
                    .env("PATH_INFO", path)
                    .env("QUERY_STRING", query)
                    .env("CONTENT_TYPE", header("content-type").unwrap_or_default())
                    .env("CONTENT_LENGTH", length.to_string())
                    .env(
                        "HTTP_CONTENT_ENCODING",
                        header("content-encoding").unwrap_or_default(),
                    )
                    .env("REMOTE_USER", "example-user")
                    .env("REMOTE_ADDR", "127.0.0.1")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap();
                let mut stdin = child.stdin.take().unwrap();
                let writer = thread::spawn(move || {
                    let _ = stdin.write_all(&body);
                });
                let output = child.wait_with_output().unwrap();
                let _ = writer.join();
                let raw = output.stdout;
                let split = raw
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|i| (i, 4))
                    .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)))
                    .unwrap();
                let cgi = String::from_utf8_lossy(&raw[..split.0]).into_owned();
                let payload = &raw[split.0 + split.1..];
                let mut status = "200 OK".to_owned();
                let mut out = String::new();
                for line in cgi.lines() {
                    match line.split_once(':') {
                        Some((n, v)) if n.eq_ignore_ascii_case("status") => {
                            status = v.trim().to_owned();
                        }
                        Some(_) => {
                            out.push_str(line);
                            out.push_str("\r\n");
                        }
                        None => {}
                    }
                }
                let _ = write!(
                    tls,
                    "HTTP/1.1 {status}\r\n{out}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = tls.write_all(payload);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    address
}

struct Hosted {
    fixture: Fixture,
    seen: Arc<Mutex<Vec<(String, String)>>>,
    served: PathBuf,
}

/// A code-host remote served by `git http-backend`, lent to the session.
fn hosted() -> Hosted {
    let dir = tempfile::tempdir().unwrap();
    let root = resolved(dir.path());
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let served = root.join("served");
    for name in ["app", "other"] {
        let bare = served.join(format!("example-org/{name}.git"));
        std::fs::create_dir_all(&bare).unwrap();
        ok(&git_in(
            &bare,
            &home,
            &["init", "-q", "--bare", "-b", "main"],
        ));
        ok(&git_in(
            &bare,
            &home,
            &["config", "http.receivepack", "true"],
        ));
        seed(
            &root.join(format!("seed-{name}")),
            &home,
            bare.to_str().unwrap(),
        );
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let rig = {
        let (served, seen) = (served.clone(), seen.clone());
        rig_with(Config::default(), move |public| {
            vec![(
                GIT_HOST.to_owned(),
                backend_server(public, GIT_HOST, served, seen),
            )]
        })
    };
    let url = format!("https://{GIT_HOST}/example-org/app.git");
    let remote = PinnedRemote::https(GIT_HOST, "/example-org/app.git").unwrap();
    let outbox = Arc::new(Outbox::new(
        OutboxConfig {
            staging: root.join("staging"),
            git: PathBuf::from("git"),
            remotes: vec![remote],
            protected: Vec::new(),
        },
        None,
    ));
    let mut context = rig.context(Profile::Standard, std::slice::from_ref(&url));
    let lent = Lent::new(
        CredentialFamilyV1::GitHttps,
        USER.to_owned(),
        SECRET.to_owned(),
    )
    .unwrap()
    .for_repositories(["/example-org/app.git"]);
    context.credentials =
        Credentials::new(BTreeMap::from([(Host::parse(GIT_HOST).unwrap(), lent)]));
    context.outbox = Some(outbox.clone());
    let session = rig.session_with(context, 1 << 20);
    let ca = root.join("box-ca.pem");
    std::fs::write(&ca, rig.box_authority.certificate_pem()).unwrap();
    let proxy = session.proxy_url("127.0.0.1", rig.broker.port());
    ok(&git_in(
        &root,
        &home,
        &[
            "clone",
            "-q",
            served.join("example-org/app.git").to_str().unwrap(),
            "work",
        ],
    ));
    let work = root.join("work");
    ok(&git_in(
        &work,
        &home,
        &["remote", "set-url", "origin", &url],
    ));
    let fixture = Fixture {
        rig,
        session,
        outbox,
        _dir: dir,
        root: root.clone(),
        home,
        bare: served.join("example-org/app.git"),
        work,
        box_config: [
            format!("http.proxy={}", proxy.as_str()),
            format!("http.sslCAInfo={}", ca.display()),
        ]
        .into_iter()
        .chain(windows_tls())
        .collect(),
    };
    Hosted {
        fixture,
        seen,
        served,
    }
}

fn basic() -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{USER}:{SECRET}"))
    )
}

#[test]
fn a_routine_push_to_a_code_host_is_replayed_with_the_lent_credential() {
    let hosted = hosted();
    let fixture = &hosted.fixture;
    let new = fixture.commit("src/app.txt", "change\n");
    let output = fixture.boxed(&["push", "-q", "origin", "main"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(fixture.remote_ref("main").as_deref(), Some(new.as_str()));
    assert_eq!(fixture.effects(), ["git.push.routine"]);
    let seen = hosted.seen.lock().unwrap().clone();
    let pushes: Vec<_> = seen
        .iter()
        .filter(|(line, _)| line.ends_with("/git-receive-pack") && line.starts_with("POST"))
        .collect();
    assert_eq!(pushes.len(), 1, "{seen:?}");
    assert_eq!(pushes[0].1, basic());
}

#[test]
fn a_push_to_a_repository_the_workspace_does_not_use_is_held() {
    let hosted = hosted();
    let fixture = &hosted.fixture;
    fixture.commit("src/app.txt", "change\n");
    let other = format!("https://{GIT_HOST}/example-org/other.git");
    let before = ok(&git_in(
        &hosted.served.join("example-org/other.git"),
        &fixture.home,
        &["rev-parse", "main"],
    ));
    let output = fixture.boxed(&["push", "-q", "-f", &other, "main"]);
    assert!(
        stderr(&output).contains("held by Guard for approval (git.push.foreign-remote"),
        "{}",
        stderr(&output)
    );
    let after = ok(&git_in(
        &hosted.served.join("example-org/other.git"),
        &fixture.home,
        &["rev-parse", "main"],
    ));
    assert_eq!(before, after);
    let seen = hosted.seen.lock().unwrap().clone();
    assert!(!seen
        .iter()
        .any(|(line, _)| line.starts_with("POST") && line.ends_with("/git-receive-pack")));
    // The lent credential reads only the workspace's own repositories.
    assert!(!seen
        .iter()
        .any(|(line, _)| line.contains("/example-org/other")));
}

#[test]
fn a_push_to_a_repository_the_host_does_not_have_is_held_without_asking_it() {
    // The outbox answers for a repository the workspace does not use itself,
    // so the lent credential never reads it, even to find it missing.
    let hosted = hosted();
    let fixture = &hosted.fixture;
    fixture.commit("src/app.txt", "change\n");
    let missing = format!("https://{GIT_HOST}/example-org/missing.git");
    let output = fixture.boxed(&["push", "-q", &missing, "main"]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("held by Guard for approval (git.push.foreign-remote"),
        "{}",
        stderr(&output)
    );
    assert_eq!(fixture.outbox.held().len(), 1);
    let seen = hosted.seen.lock().unwrap().clone();
    assert!(!seen
        .iter()
        .any(|(line, _)| line.contains("/example-org/missing")));
}

/// The refusal events the broker recorded for a held effect.
fn held_refusals(fixture: &Fixture) -> usize {
    fixture
        .rig
        .audit
        .events()
        .iter()
        .filter(|e| e.route == "deny" && e.refusal == Some("broker_held_effect") && e.port == 443)
        .count()
}

#[test]
fn a_push_body_the_outbox_cannot_read_is_refused_as_held() {
    let hosted = hosted();
    let fixture = &hosted.fixture;
    let (status, _, stream) =
        connect_to(&fixture.rig, &fixture.session, &format!("{GIT_HOST}:443"));
    assert_eq!(status, 200);
    let mut tls = box_tls(&fixture.rig, stream, GIT_HOST);
    let body = b"not a push";
    write!(
        tls,
        "POST /example-org/app.git/git-receive-pack HTTP/1.1\r\nHost: {GIT_HOST}\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .unwrap();
    tls.write_all(body).unwrap();
    tls.flush().unwrap();
    let (status, _, _) = read_response(&mut tls);
    assert_eq!(status, 403);
    // The broker records the refusal once the connection is done with.
    drop(tls);
    fixture.rig.audit.wait_for("deny");
    assert_eq!(held_refusals(fixture), 1);
    // A push the outbox cannot read still carries the unknown class.
    assert!(fixture
        .rig
        .audit
        .events()
        .iter()
        .any(|e| e.refusal == Some("broker_held_effect") && e.effect == Some("unknown")));
    assert!(fixture.outbox.held().is_empty());
    let seen = hosted.seen.lock().unwrap().clone();
    assert!(!seen.iter().any(|(line, _)| line.starts_with("POST")));
}
