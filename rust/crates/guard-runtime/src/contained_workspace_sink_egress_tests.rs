use super::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

const PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

fn reply(payload: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": "guard-store-result.v1",
        "status": "ok",
        "code": "ok",
        "payload": payload,
    }))
    .unwrap()
}

fn session(port: u64) -> Value {
    json!({
        "enabled": true,
        "port": port,
        "proxy_url": format!("http://guard:{}@127.0.0.1:{port}", "a".repeat(64)),
        "certificate_pem": PEM,
        "profile": "standard",
        "pins": 3,
    })
}

fn arguments(guard_home: PathBuf) -> Arguments {
    Arguments {
        harness: "codex".into(),
        guard_home,
        workspace: PathBuf::from("/w/project"),
        request_file: PathBuf::from("/w/request.json"),
        request_sha256: "0".repeat(64),
        home: PathBuf::from("/w/home"),
    }
}

#[test]
fn an_enabled_reply_names_the_session() {
    let egress = Egress::from_reply(&reply(session(48123))).unwrap();
    assert_eq!(egress.port, 48123);
}

#[test]
fn any_other_reply_means_no_network() {
    let mut cases = vec![
        reply(json!({"enabled": false})),
        reply(session(0)),
        reply(session(70000)),
        b"not json".to_vec(),
        serde_json::to_vec(&json!({"status": "error", "payload": session(48123)})).unwrap(),
    ];
    let mut elsewhere = session(48123);
    elsewhere["proxy_url"] = json!("http://guard:t@192.0.2.10:48123");
    cases.push(reply(elsewhere));
    let mut other_port = session(48123);
    other_port["proxy_url"] = json!("http://guard:t@127.0.0.1:48124");
    cases.push(reply(other_port));
    let mut not_pem = session(48123);
    not_pem["certificate_pem"] = json!("garbage");
    cases.push(reply(not_pem));
    let mut huge = session(48123);
    huge["certificate_pem"] = json!(format!("{PEM}{}", "A".repeat(MAX_CERTIFICATE_BYTES)));
    cases.push(reply(huge));
    for case in cases {
        assert!(Egress::from_reply(&case).is_none());
    }
}

#[test]
fn the_box_environment_points_every_client_at_the_broker() {
    let directory = tempfile::tempdir().unwrap();
    let egress = Egress::from_reply(&reply(session(48123))).unwrap();
    let mut environment = BTreeMap::new();
    egress.apply(directory.path(), &mut environment).unwrap();
    for name in PROXY_VARIABLES {
        assert!(environment[*name].ends_with("@127.0.0.1:48123"), "{name}");
    }
    assert_eq!(environment["NO_PROXY"], NO_PROXY);
    let bundle = std::fs::read_to_string(&environment["SSL_CERT_FILE"]).unwrap();
    assert!(bundle.ends_with(PEM));
    for name in BUNDLE_VARIABLES {
        assert_eq!(environment[*name], environment["SSL_CERT_FILE"], "{name}");
    }
    let authority = std::fs::read_to_string(&environment["NODE_EXTRA_CA_CERTS"]).unwrap();
    assert_eq!(authority, PEM);
    for (name, value) in SWITCH_VARIABLES {
        assert_eq!(environment[*name], *value, "{name}");
    }
    for path in [
        &environment["SSL_CERT_FILE"],
        &environment["NODE_EXTRA_CA_CERTS"],
    ] {
        assert!(Path::new(path).starts_with(directory.path()));
    }
    for name in CODE_HOST_TOKEN_VARIABLES {
        assert!(!environment.contains_key(*name), "{name}");
    }
}

#[test]
fn a_lent_code_host_token_gives_the_box_only_a_placeholder() {
    let directory = tempfile::tempdir().unwrap();
    let mut lending = session(48123);
    lending["code_host_token"] = json!(true);
    let egress = Egress::from_reply(&reply(lending)).unwrap();
    let mut environment = BTreeMap::new();
    egress.apply(directory.path(), &mut environment).unwrap();
    for name in CODE_HOST_TOKEN_VARIABLES {
        assert_eq!(environment[*name], CODE_HOST_PLACEHOLDER, "{name}");
    }
}

#[test]
fn a_lent_registry_token_gives_npm_only_a_placeholder_under_its_key() {
    let directory = tempfile::tempdir().unwrap();
    let mut lending = session(48123);
    lending["registry_tokens"] = json!([
        "//registry.packages.example.test/npm/private/",
        "//root.example.test/",
        "//bad host.example.test/",
        "//equals.example.test/a=b/",
        "//noslash.example.test/path",
        "registry.packages.example.test/",
        7
    ]);
    let egress = Egress::from_reply(&reply(lending)).unwrap();
    let mut environment = BTreeMap::new();
    egress.apply(directory.path(), &mut environment).unwrap();
    let keys: Vec<&String> = environment
        .keys()
        .filter(|name| name.starts_with("npm_config_//"))
        .collect();
    assert_eq!(
        keys,
        [
            "npm_config_//registry.packages.example.test/npm/private/:_authToken",
            "npm_config_//root.example.test/:_authToken",
        ]
    );
    for key in keys {
        assert_eq!(environment[key], CODE_HOST_PLACEHOLDER);
    }
}

#[test]
fn the_host_never_writes_through_a_link_the_box_left() {
    let directory = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("kept.txt");
    std::fs::write(&target, "kept").unwrap();
    let private_tmp = directory.path().join("tmp");
    std::fs::create_dir(&private_tmp).unwrap();
    for name in [AUTHORITY_FILE, BUNDLE_FILE] {
        std::os::unix::fs::symlink(&target, private_tmp.join(name)).unwrap();
    }
    std::os::unix::fs::symlink(&target, directory.path().join("gitconfig")).unwrap();
    let egress = Egress::from_reply(&reply(session(48123))).unwrap();
    let mut environment = BTreeMap::new();
    egress.apply(&private_tmp, &mut environment).unwrap();
    write_git_config(directory.path(), Some(&egress)).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
    for path in [
        private_tmp.join(AUTHORITY_FILE),
        private_tmp.join(BUNDLE_FILE),
        directory.path().join("gitconfig"),
    ] {
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_file(), "{}", path.display());
    }
    // A directory swapped for a link is refused, not followed.
    let swapped = directory.path().join("swapped");
    std::os::unix::fs::symlink(outside.path(), &swapped).unwrap();
    assert!(egress.apply(&swapped, &mut environment).is_err());
    assert!(!outside.path().join(AUTHORITY_FILE).exists());
}

#[test]
fn a_session_with_pinned_services_sends_localhost_through_the_broker() {
    let directory = tempfile::tempdir().unwrap();
    let mut pinned = session(48123);
    pinned["pinned_local"] = json!(true);
    let egress = Egress::from_reply(&reply(pinned)).unwrap();
    let mut environment = BTreeMap::new();
    egress.apply(directory.path(), &mut environment).unwrap();
    for name in ["NO_PROXY", "no_proxy"] {
        assert_eq!(environment[name], NO_PROXY_PINNED);
        assert!(!environment[name]
            .split(',')
            .any(|entry| entry == "localhost"));
    }
}

#[test]
fn the_request_names_this_run_session() {
    let arguments = arguments(PathBuf::from("/w/guard"));
    let payload = json!({"session_id": "session-1"});
    let body = request(&arguments, payload.as_object().unwrap(), "/w/project").unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["operation"], "guard_store");
    assert_eq!(body["request"]["method"], METHOD);
    assert_eq!(body["request"]["store_path"], "/w/guard/guard.db");
    assert_eq!(
        body["request"]["args"],
        json!({
            "harness": "codex",
            "session": "session-1",
            "workspace": "/w/project",
            "home": "/w/home",
        })
    );
    // A run that names no session asks for none: it would otherwise share
    // the broker session of every other unnamed run.
    for payload in [
        json!({}),
        json!({"session_id": ""}),
        json!({"session_id": "  "}),
    ] {
        assert!(request(&arguments, payload.as_object().unwrap(), "/w/project").is_none());
    }
}

#[test]
fn with_the_gate_off_the_resident_is_not_asked() {
    let guard_home = tempfile::tempdir().unwrap();
    let arguments = arguments(guard_home.path().to_path_buf());
    // No gate file and no resident: no session, and no wait for one.
    let started = Instant::now();
    assert!(open(&arguments, &Map::new(), "/w/project").is_none());
    assert!(started.elapsed() < Duration::from_millis(SESSION_BUDGET_MS));
}

#[test]
fn with_the_gate_on_and_no_resident_the_box_has_no_network() {
    use guard_egress_broker::gate::{self, Gate};
    let guard_home = tempfile::tempdir().unwrap();
    let gate = Gate::new(
        ["codex".to_owned()].into(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    gate::write(guard_home.path(), &gate).unwrap();
    let arguments = arguments(guard_home.path().to_path_buf());
    assert!(gate::enabled(guard_home.path(), "codex").is_some());
    // The broker's owner is not running: no session, so no proxy and no
    // network grant, within the session budget (S7, GSB-T074).
    let started = Instant::now();
    assert!(open(&arguments, &Map::new(), "/w/project").is_none());
    assert!(started.elapsed() <= Duration::from_millis(SESSION_BUDGET_MS + 500));
}

#[test]
fn the_linux_route_relays_a_private_socket_to_the_broker() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let route = linux_route(&root, 48123).unwrap();
    let socket = root.join(crate::contained_egress_forward::SOCKET_NAME);
    assert_eq!(route["port"], 48123);
    assert_eq!(route["socket"], socket.to_str().unwrap());
    assert!(Path::new(route["forwarder"].as_str().unwrap()).is_absolute());
    assert!(socket.exists());
    // The socket is served once; a second route for the same run fails.
    assert!(linux_route(&root, 48123).is_none());
}

#[test]
fn ssh_remotes_of_pinned_code_hosts_fetch_over_https_in_the_box() {
    let mut payload = session(48123);
    payload["git_ssh_hosts"] = json!([
        "code.example.test",
        "bad host\"]\n[core]",
        7,
        "mirror.example.test",
        "Code.Example.Test"
    ]);
    let egress = Egress::from_reply(&reply(payload)).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("gitconfig");
    std::fs::write(&config, egress.git_config()).unwrap();
    let repository = directory.path().join("repository");
    let git = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(&repository)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", &config)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    std::fs::create_dir(&repository).unwrap();
    git(&["init", "-q"]);
    for (name, remote) in [
        ("scp", "git@code.example.test:owner/app.git"),
        ("url", "ssh://git@mirror.example.test/owner/app.git"),
        ("other", "git@other.example.test:owner/app.git"),
        ("port", "ssh://git@code.example.test:22/owner/app.git"),
        ("plus", "git+ssh://git@code.example.test/owner/app.git"),
        (
            "swapped",
            "ssh+git://git@code.example.test:22/owner/app.git",
        ),
        // The remote's own spelling: Git matches rewrites case-sensitively.
        ("mixed", "git@Code.Example.Test:owner/app.git"),
        ("mixed-url", "ssh://git@Code.Example.Test/owner/app.git"),
    ] {
        git(&["remote", "add", name, remote]);
    }
    // Every spelling the resident takes as an SSH remote of the host.
    for name in ["port", "plus", "swapped", "mixed", "mixed-url"] {
        assert_eq!(
            git(&["remote", "get-url", name]),
            "https://code.example.test/owner/app.git",
            "{name}"
        );
    }
    assert_eq!(
        git(&["remote", "get-url", "scp"]),
        "https://code.example.test/owner/app.git"
    );
    assert_eq!(
        git(&["remote", "get-url", "url"]),
        "https://mirror.example.test/owner/app.git"
    );
    // A host the reply does not name keeps SSH, which has no route out.
    assert_eq!(
        git(&["remote", "get-url", "other"]),
        "git@other.example.test:owner/app.git"
    );
}

#[test]
fn without_ssh_hosts_the_box_git_configuration_stays_empty() {
    let egress = Egress::from_reply(&reply(session(48123))).unwrap();
    assert_eq!(egress.git_config(), "");
}

#[test]
fn local_remotes_reach_the_outbox_by_its_name_in_the_box() {
    let id = "0123456789abcdef0123456789abcdef";
    let mut payload = session(48123);
    payload["outbox_remotes"] = json!([
        {"id": id, "url": "/srv/example/remote.git"},
        {"id": id, "url": "file:///srv/example/other.git"},
        {"id": id, "url": "relative/remote.git"},
        {"id": id, "url": "/srv/a\"]\n[core]"},
        {"id": "NOT-AN-ID", "url": "/srv/example/remote.git"},
        {"id": id},
    ]);
    let egress = Egress::from_reply(&reply(payload)).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("gitconfig");
    std::fs::write(&config, egress.git_config()).unwrap();
    let repository = directory.path().join("repository");
    let git = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(&repository)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", &config)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    std::fs::create_dir(&repository).unwrap();
    git(&["init", "-q"]);
    git(&["remote", "add", "plain", "/srv/example/remote.git"]);
    git(&["remote", "add", "file", "file:///srv/example/other.git"]);
    git(&["remote", "add", "other", "/srv/example/elsewhere.git"]);
    let outbox = format!("https://{}/{id}.git", guard_egress_broker::OUTBOX_HOST);
    assert_eq!(git(&["remote", "get-url", "plain"]), outbox);
    assert_eq!(git(&["remote", "get-url", "file"]), outbox);
    assert_eq!(
        git(&["remote", "get-url", "other"]),
        "/srv/example/elsewhere.git"
    );
    // Nothing the reply names opens a section of its own.
    let written = std::fs::read_to_string(&config).unwrap();
    assert!(!written.contains("[core]"));
    assert_eq!(written.matches("insteadOf").count(), 2);
}

fn lease_root(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "hol-guard-egress-{name}-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    std::fs::create_dir(&root).unwrap();
    root
}

#[test]
fn with_no_running_resident_the_session_comes_through_the_lease_and_keeps_it() {
    let root = lease_root("cold");
    let lease = crate::managed_resident::HeldLease::acquire(&root).unwrap();
    let mut asked = false;
    let egress = connect(
        Some(lease),
        || None,
        |_| {
            asked = true;
            Some(reply(session(48123)))
        },
    )
    .unwrap();
    assert!(asked);
    assert_eq!(egress.port, 48123);
    assert!(egress.lease.is_some());
    drop(egress);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_running_resident_answers_without_a_start() {
    let root = lease_root("warm");
    let lease = crate::managed_resident::HeldLease::acquire(&root).unwrap();
    let egress = connect(
        Some(lease),
        || Some(reply(session(48124))),
        |_| panic!("a running resident answered"),
    )
    .unwrap();
    assert_eq!(egress.port, 48124);
    assert!(egress.lease.is_some());
    drop(egress);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn with_no_lease_or_a_refused_reply_the_box_has_no_network() {
    // A running resident is not asked without the sink's lease: it could
    // exit mid-command once its other owner leaves.
    assert!(connect(
        None,
        || panic!("no session without the sink's lease"),
        |_| panic!("no lease to start through"),
    )
    .is_none());
    let root = lease_root("refused");
    let lease = crate::managed_resident::HeldLease::acquire(&root).unwrap();
    let refused = serde_json::to_vec(&json!({"status": "error", "code": "denied"})).unwrap();
    assert!(connect(Some(lease), || None, |_| Some(refused)).is_none());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn only_a_well_formed_self_check_placeholder_is_taken() {
    let mut payload = session(48123);
    assert_eq!(
        Egress::from_reply(&reply(payload.clone()))
            .unwrap()
            .self_check_placeholder(),
        None
    );
    payload["self_check_placeholder"] = json!("hol-guard-placeholder-00ff");
    assert_eq!(
        Egress::from_reply(&reply(payload.clone()))
            .unwrap()
            .self_check_placeholder(),
        Some("hol-guard-placeholder-00ff")
    );
    for bad in [
        json!("hol-guard-placeholder-"),
        json!("hol-guard-placeholder-00FF"),
        json!("hol-guard-placeholder-00\r\nX: y"),
        json!(format!("hol-guard-placeholder-{}", "0".repeat(65))),
        json!("other-00ff"),
        json!(7),
    ] {
        payload["self_check_placeholder"] = bad.clone();
        let egress = Egress::from_reply(&reply(payload.clone())).unwrap();
        assert_eq!(egress.self_check_placeholder(), None, "{bad}");
    }
}
