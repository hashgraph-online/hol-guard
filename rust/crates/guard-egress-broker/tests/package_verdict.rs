//! Package verdicts at fetch time, end to end (GSB-T180, T184): an install
//! in the box downloads through the broker, which hands on a pinned or
//! cleared artifact, holds an unknown one, blocks a bad one, and never
//! lets a held or blocked artifact's bytes reach the box.

mod rig;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;

use guard_egress_broker::effect_release::{EffectRelease, HeldEffect, Release};
use guard_egress_broker::pins::PinInputs;
use guard_egress_broker::registry_verdict::{
    Artifact, Ecosystem, Integrity, Packages, Verdict, DEFAULT_MIN_RELEASE_AGE,
};
use guard_egress_broker::{
    Authority, Config, Context, Credentials, Exchanges, Host, Pins, Profile,
};
use rig::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const REGISTRY: &str = "registry.example.test";
const TARBALL: &[u8] = b"synthetic package tarball bytes";
const METADATA: &str = "{\"name\":\"example-widget\"}";

/// Serves the tarball for any `.tgz` path and a package document for any
/// other, and records each request head it receives. Version 4.0.4 is a
/// miss, 3.0.2 a redirect and 1.0.1 a switch of protocols, each carrying
/// the tarball's bytes.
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
fn packument(name: &str, when: &str) -> String {
    format!(
        "{{\"name\":\"{name}\",\"time\":{{\"created\":\"{when}\",\"1.0.0\":\"{when}\"}},\
         \"versions\":{{\"1.0.0\":{{\"dist\":{{\"integrity\":\"{}\"}}}}}}}}",
        Integrity::of(TARBALL).sha512
    )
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
        exchanges: Default::default(),
        packs: Default::default(),
        release: None,
        effect_policy: Default::default(),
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
        exchanges: Default::default(),
        packs: Default::default(),
        release: None,
        effect_policy: Default::default(),
    };
    let (status, refusal, body) = request(&setup, context, TGZ);
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert!(!body.windows(TARBALL.len()).any(|window| window == TARBALL));
    assert_eq!(packages.holds().len(), 1);
}

/// The whole response a request gets, head and body.
fn raw_response(setup: &Setup, line: &str) -> String {
    let (context, _) = context(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    let session = setup.rig.session_with(context, 64 * 1024);
    let (status, _, stream) = connect_to(&setup.rig, &session, &format!("{REGISTRY}:443"));
    assert_eq!(status, 200);
    let mut tls = box_tls(&setup.rig, stream, REGISTRY);
    write!(tls, "{line} HTTP/1.1\r\nHost: {REGISTRY}\r\n\r\n").unwrap();
    tls.flush().unwrap();
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response);
    String::from_utf8_lossy(&response).into_owned()
}

#[test]
fn a_miss_or_redirect_for_an_artifact_reaches_the_box_without_its_body() {
    let setup = setup();
    let tarball = String::from_utf8_lossy(TARBALL).into_owned();
    let miss = raw_response(&setup, "GET /example-widget/-/example-widget-4.0.4.tgz");
    assert!(miss.starts_with("HTTP/1.1 404 "), "{miss}");
    assert!(miss.ends_with("\r\n\r\n") && !miss.contains(&tarball));
    let moved = raw_response(&setup, "GET /example-widget/-/example-widget-3.0.2.tgz");
    assert!(moved.starts_with("HTTP/1.1 302 "), "{moved}");
    assert!(moved.contains("Location: https://mirror.example.test/widget.tgz\r\n"));
    assert!(moved.ends_with("\r\n\r\n") && !moved.contains(&tarball));
}

#[test]
fn a_switch_of_protocols_for_an_artifact_is_refused() {
    let setup = setup();
    for line in [
        "GET /example-widget/-/example-widget-1.0.1.tgz",
        "HEAD /example-widget/-/example-widget-1.0.1.tgz",
    ] {
        let answer = raw_response(&setup, line);
        assert!(answer.starts_with("HTTP/1.1 502 "), "{answer}");
        assert!(!answer.contains(&String::from_utf8_lossy(TARBALL).into_owned()));
    }
}

#[test]
fn a_registry_that_repeats_an_exchanged_value_never_hands_it_to_the_box() {
    const VALUE: &str = "synthetic-workspace-secret-value-0002";
    let setup = setup();
    let (mut context, _) = context(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    let mut exchanges = Exchanges::default();
    let placeholder = exchanges
        .bind(
            Host::parse(REGISTRY).unwrap(),
            zeroize::Zeroizing::new(VALUE.to_owned()),
        )
        .unwrap();
    assert!(context.credentials.register_known(VALUE.as_bytes()));
    context.exchanges = exchanges;
    let extra = format!("Authorization: Bearer {placeholder}\r\n");
    let (_, _, body) = request_with(&setup, context, "GET /echo", &extra);
    assert!(!body
        .windows(VALUE.len())
        .any(|window| window == VALUE.as_bytes()));
    // The registry did receive the value: the screen, not the exchange,
    // kept it from the box.
    assert!(setup.seen.lock().unwrap()[0].contains(VALUE));
}

/// A store of saved answers: it records each review it is asked to raise
/// and releases what `answer` says.
#[derive(Debug)]
struct Reviews {
    answer: Release,
    asked: Mutex<Vec<HeldEffect>>,
}

impl EffectRelease for Reviews {
    fn release(&self, _effect: &HeldEffect) -> Release {
        self.answer
    }

    fn ask(&self, effect: &HeldEffect) {
        self.asked.lock().unwrap().push(effect.clone());
    }
}

fn reviewed(answer: Release) -> (Context, Arc<Reviews>) {
    let reviews = Arc::new(Reviews {
        answer,
        asked: Mutex::new(Vec::new()),
    });
    let (mut context, _) = context(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    context.release = Some(reviews.clone());
    (context, reviews)
}

#[test]
fn a_held_artifact_raises_a_review_that_names_the_package() {
    let setup = setup();
    let (context, reviews) = reviewed(Release::Ask);
    let (status, refusal, body) = request(&setup, context, TGZ);
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert!(!body.windows(TARBALL.len()).any(|window| window == TARBALL));
    let asked = reviews.asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].binding.class.as_str(), "package.install.held");
    assert_eq!(asked[0].preview.destination, REGISTRY);
    assert_eq!(asked[0].preview.items[0], "npm example-widget 1.0.0");
}

#[test]
fn an_approved_artifact_reaches_the_box() {
    let setup = setup();
    let (context, reviews) = reviewed(Release::Always);
    let (status, _, body) = request(&setup, context, TGZ);
    assert_eq!(status, 200);
    assert!(body.windows(TARBALL.len()).any(|window| window == TARBALL));
    assert!(reviews.asked.lock().unwrap().is_empty());
    let event = setup.rig.audit.wait_for("registry");
    assert_eq!(event.effect, Some("package.install.held"));
}

#[test]
fn an_approval_never_releases_a_bad_verdict() {
    let setup = setup();
    let (mut context, _) = reviewed(Release::Always);
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.verdict(
        widget("1.0.0"),
        Verdict::Bad {
            reason: "synthetic".into(),
        },
    );
    context.packages = Some(Arc::new(packages));
    let (status, refusal, _) = request(&setup, context, TGZ);
    assert_eq!((status, refusal.as_str()), (403, "broker_package_blocked"));
}

#[test]
fn a_policy_that_denies_the_class_outranks_a_saved_answer() {
    use guard_contracts::{
        EffectPolicyOutcome, EffectPolicyRuleV1, EffectPolicySchemaVersion, EffectPolicySet,
        EffectPolicySource, EffectPolicyV1, EffectRegistry,
    };
    let setup = setup();
    let (mut context, reviews) = reviewed(Release::Always);
    let policy = EffectPolicyV1 {
        schema_version: EffectPolicySchemaVersion::V1,
        id: "local.no-new-packages".to_owned(),
        source: EffectPolicySource::Local,
        rules: vec![EffectPolicyRuleV1 {
            id: "deny".to_owned(),
            classes: vec!["package.install.held".to_owned()],
            target_digests: None,
            outcome: EffectPolicyOutcome::Denied,
        }],
    };
    context.effect_policy =
        Arc::new(EffectPolicySet::compile(EffectRegistry::built_in(), &[policy]).unwrap());
    let (status, refusal, body) = request(&setup, context, TGZ);
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert!(!body.windows(TARBALL.len()).any(|window| window == TARBALL));
    assert!(reviews.asked.lock().unwrap().is_empty());
}

#[test]
fn a_session_out_of_hold_room_raises_no_more_reviews() {
    use guard_egress_broker::registry_verdict::{Hold, HoldReason};
    let setup = setup();
    let (mut context, reviews) = reviewed(Release::Ask);
    let packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    for index in 0..256 {
        assert!(packages.hold(&Hold {
            artifact: widget(&format!("0.0.{index}")),
            integrity: "sha512-synthetic".to_owned(),
            reason: HoldReason::Unknown,
        }));
    }
    context.packages = Some(Arc::new(packages));
    let (status, refusal, _) = request(&setup, context, TGZ);
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert!(reviews.asked.lock().unwrap().is_empty());
}

/// GSR-T052: with no pin and no verdict, the public registry's own package
/// document dates the release. An old one on the bytes the registry lists is
/// handed on; a release dated too recently is still held.
#[test]
fn an_unpinned_release_the_registry_dates_as_old_is_handed_on() {
    let setup = setup();
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.trust_metadata(REGISTRY);
    let (context, packages) = context(packages);
    let (status, refusal, body) =
        request(&setup, context, "GET /aged-widget/-/aged-widget-1.0.0.tgz");
    assert_eq!((status, refusal.as_str()), (200, ""));
    assert_eq!(body, TARBALL);
    assert!(packages.holds().is_empty());
    let seen = setup.seen.lock().unwrap();
    assert!(seen
        .iter()
        .any(|head| head.starts_with("GET /aged-widget ")));
}

#[test]
fn an_unpinned_release_the_registry_dates_as_new_is_still_held() {
    let setup = setup();
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.trust_metadata(REGISTRY);
    let (context, packages) = context(packages);
    let (status, refusal, body) = request(
        &setup,
        context,
        "GET /fresh-widget/-/fresh-widget-1.0.0.tgz",
    );
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert!(!body.windows(TARBALL.len()).any(|window| window == TARBALL));
    assert_eq!(packages.holds().len(), 1);
}

#[test]
fn a_registry_whose_documents_are_not_trusted_dates_nothing() {
    let setup = setup();
    let (context, packages) = context(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    let (status, refusal, _) = request(&setup, context, "GET /aged-widget/-/aged-widget-1.0.0.tgz");
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert_eq!(packages.holds().len(), 1);
    let seen = setup.seen.lock().unwrap();
    assert!(!seen
        .iter()
        .any(|head| head.starts_with("GET /aged-widget ")));
}
