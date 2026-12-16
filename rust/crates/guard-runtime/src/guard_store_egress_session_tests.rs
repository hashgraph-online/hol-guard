use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpStream;

use base64::Engine;
use serde_json::Map;

use super::*;
use crate::guard_store_cmd_vectors_tests::temp_home;

fn args(harness: &str, session: &str, workspace: &Path, home: &Path) -> Map<String, Value> {
    json!({
        "harness": harness,
        "session": session,
        "workspace": workspace.to_str().unwrap(),
        "home": home.to_str().unwrap(),
    })
    .as_object()
    .unwrap()
    .clone()
}

fn turn_on(guard_home: &Path, harness: &str, profile: Profile) {
    let harnesses: BTreeSet<String> = [harness.to_owned()].into_iter().collect();
    let gate = gate::Gate::new(harnesses, profile, BTreeSet::new()).unwrap();
    gate::write(guard_home, &gate).unwrap();
}

#[test]
fn outside_the_resident_there_is_no_broker() {
    let guard_home = temp_home("egress-owner");
    turn_on(&guard_home, "codex", Profile::Standard);
    let connection = Connection::open_in_memory().unwrap();
    let map = args("codex", "s1", &guard_home, &guard_home);
    let result = open(&connection, guard_home.to_str().unwrap(), &Args(&map), None);
    assert!(matches!(
        result,
        Err(StoreError::Invalid("egress_session_unavailable"))
    ));
}

#[test]
fn the_gate_off_answers_disabled() {
    let guard_home = temp_home("egress-off");
    let map = args("codex", "s1", &guard_home, &guard_home);
    let reply = open_session(&guard_home, &Args(&map)).unwrap();
    assert_eq!(reply, json!({"enabled": false}));
    turn_on(&guard_home, "cursor", Profile::Standard);
    let reply = open_session(&guard_home, &Args(&map)).unwrap();
    assert_eq!(reply, json!({"enabled": false}));
}

#[test]
fn a_malformed_request_is_refused() {
    let guard_home = temp_home("egress-invalid");
    turn_on(&guard_home, "codex", Profile::Standard);
    for map in [
        args("bad harness", "s1", &guard_home, &guard_home),
        args("codex", "s1", Path::new("relative"), &guard_home),
        args("codex", "", &guard_home, &guard_home),
        args("codex", " ", &guard_home, &guard_home),
        args(
            "codex",
            &"s".repeat(MAX_SESSION_ID_BYTES + 1),
            &guard_home,
            &guard_home,
        ),
    ] {
        assert!(matches!(
            open_session(&guard_home, &Args(&map)),
            Err(StoreError::Invalid("egress_session_invalid"))
        ));
    }
}

#[test]
fn a_session_is_reused_within_its_key_and_is_live_on_the_broker() {
    let guard_home = temp_home("egress-on");
    let workspace = guard_home.join("work");
    std::fs::create_dir_all(&workspace).unwrap();
    turn_on(&guard_home, "omp", Profile::Strict);
    let first = open_session(
        &guard_home,
        &Args(&args("omp", "a", &workspace, &guard_home)),
    )
    .unwrap();
    let again = open_session(
        &guard_home,
        &Args(&args("omp", "a", &workspace, &guard_home)),
    )
    .unwrap();
    let other = open_session(
        &guard_home,
        &Args(&args("omp", "b", &workspace, &guard_home)),
    )
    .unwrap();
    assert_eq!(first["enabled"], json!(true));
    assert_eq!(first["profile"], json!("strict"));
    assert_eq!(first["proxy_url"], again["proxy_url"]);
    assert_ne!(first["proxy_url"], other["proxy_url"]);
    assert!(first["certificate_pem"]
        .as_str()
        .unwrap()
        .starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(first["pins"].as_u64().unwrap() > 0);
    assert_eq!(first["pinned_local"], json!(false));

    // The session answers on the broker: a raw address is refused with the
    // broker's own refusal, not the 407 an unknown identity gets.
    let proxy = first["proxy_url"].as_str().unwrap();
    let credential = proxy
        .strip_prefix("http://")
        .and_then(|rest| rest.split_once('@'))
        .map(|(credential, _)| credential)
        .unwrap();
    let port = first["port"].as_u64().unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port as u16)).unwrap();
    let header = base64::engine::general_purpose::STANDARD.encode(credential);
    write!(
        stream,
        "CONNECT 192.0.2.10:443 HTTP/1.1\r\nHost: 192.0.2.10:443\r\nProxy-Authorization: Basic {header}\r\n\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
}

#[test]
fn a_newly_protected_branch_rebuilds_the_session() {
    let guard_home = temp_home("egress-protected");
    let workspace = guard_home.join("work");
    std::fs::create_dir_all(&workspace).unwrap();
    turn_on(&guard_home, "omp", Profile::Standard);
    let open = || {
        open_session(
            &guard_home,
            &Args(&args("omp", "a", &workspace, &guard_home)),
        )
        .unwrap()
    };
    let first = open();
    assert_eq!(first["proxy_url"], open()["proxy_url"]);
    let harnesses: BTreeSet<String> = ["omp".to_owned()].into_iter().collect();
    let gate = gate::Gate::new(harnesses, Profile::Standard, BTreeSet::new())
        .unwrap()
        .with_protected_refs(["refs/heads/release/*".to_owned()].into_iter().collect())
        .unwrap();
    gate::write(&guard_home, &gate).unwrap();
    // The old outbox holds the old patterns, so the session is not reused.
    assert_ne!(first["proxy_url"], open()["proxy_url"]);
}

#[test]
fn turning_unattended_on_or_off_rebuilds_the_session() {
    let guard_home = temp_home("egress-unattended");
    let workspace = guard_home.join("work");
    std::fs::create_dir_all(&workspace).unwrap();
    turn_on(&guard_home, "omp", Profile::Standard);
    let open = || {
        open_session(
            &guard_home,
            &Args(&args("omp", "a", &workspace, &guard_home)),
        )
        .unwrap()
    };
    let attended = open();
    assert_eq!(attended["proxy_url"], open()["proxy_url"]);
    let harnesses: BTreeSet<String> = ["omp".to_owned()].into_iter().collect();
    let write = |unattended: bool| {
        let gate = gate::Gate::new(harnesses.clone(), Profile::Standard, BTreeSet::new())
            .unwrap()
            .with_unattended(unattended);
        gate::write(&guard_home, &gate).unwrap();
    };
    // The releaser holds the flag, so each change opens a new session.
    write(true);
    let unattended = open();
    assert_ne!(attended["proxy_url"], unattended["proxy_url"]);
    assert_eq!(unattended["proxy_url"], open()["proxy_url"]);
    write(false);
    assert_ne!(unattended["proxy_url"], open()["proxy_url"]);
}

#[test]
fn session_keys_do_not_collide_across_name_boundaries() {
    assert_ne!(session_key("ab", "c", "/w"), session_key("a", "bc", "/w"));
    assert_eq!(session_key("a", "b", "/w"), session_key("a", "b", "/w"));
}

#[test]
fn the_daemon_port_the_state_file_records_is_never_a_broker_destination() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join("daemon-state.json"), r#"{"port": 61234}"#).unwrap();
    let reserved = super::reserved_ports(home.path());
    assert!(reserved.contains(&61234) && reserved.contains(&5474));
    assert!(!reserved.contains(&3000));
}

#[test]
fn a_local_remote_outside_the_workspace_is_named_in_the_outbox() {
    if crate::guard_store_egress_credentials::system_git().is_none() {
        return;
    }
    let guard_home = temp_home("egress-outbox");
    let workspace = guard_home.join("work");
    let remote = guard_home.join("remote.git");
    std::fs::create_dir_all(&workspace).unwrap();
    let git = |dir: &Path, args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap()
            .status;
        assert!(status.success(), "{args:?}");
    };
    git(&guard_home, &["init", "-q", "--bare", "remote.git"]);
    git(&workspace, &["init", "-q"]);
    let named = remote.to_str().unwrap();
    git(&workspace, &["remote", "add", "origin", named]);
    turn_on(&guard_home, "omp", Profile::Standard);
    let reply = open_session(
        &guard_home,
        &Args(&args("omp", "outbox", &workspace, &guard_home)),
    )
    .unwrap();
    assert_eq!(reply["outbox"], json!(true));
    let remotes = reply["outbox_remotes"].as_array().unwrap();
    assert_eq!(remotes.len(), 1);
    assert_eq!(remotes[0]["url"], json!(named));
    let id = remotes[0]["id"].as_str().unwrap();
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn a_stored_effect_policy_rebuilds_the_session_and_a_bad_one_opens_none() {
    let guard_home = temp_home("egress-effect-policy");
    let workspace = guard_home.join("work");
    std::fs::create_dir_all(&workspace).unwrap();
    turn_on(&guard_home, "omp", Profile::Standard);
    let open = || {
        open_session(
            &guard_home,
            &Args(&args("omp", "a", &workspace, &guard_home)),
        )
        .unwrap()
    };
    let first = open();
    assert_eq!(first["enabled"], json!(true));
    let policy = guard_contracts::EffectPolicyV1 {
        schema_version: guard_contracts::EffectPolicySchemaVersion::V1,
        id: "local.no-web-reads".to_owned(),
        source: guard_contracts::EffectPolicySource::Local,
        rules: vec![guard_contracts::EffectPolicyRuleV1 {
            id: "deny-web-reads".to_owned(),
            classes: vec!["web.read.bounded".to_owned()],
            target_digests: None,
            outcome: guard_contracts::EffectPolicyOutcome::Denied,
        }],
    };
    effect_policy_file::write(
        &guard_home,
        &effect_policy_file::EffectPolicies::new(vec![policy]),
    )
    .unwrap();
    // The old session holds the old rules, so it is not reused.
    let governed = open();
    assert_eq!(governed["enabled"], json!(true));
    assert_ne!(first["proxy_url"], governed["proxy_url"]);
    assert_eq!(governed["proxy_url"], open()["proxy_url"]);
    // A policy file that does not load opens no broker, so the box keeps
    // its deny-everything network instead of losing the rules.
    std::fs::write(effect_policy_file::effect_policy_path(&guard_home), b"{").unwrap();
    assert_eq!(open(), json!({"enabled": false}));
}

#[test]
fn a_strict_run_still_rewrites_ssh_remotes_without_lending() {
    let guard_home = temp_home("egress-strict-ssh");
    let workspace = guard_home.join("work");
    let git = workspace.join(".git");
    std::fs::create_dir_all(git.join("objects")).unwrap();
    std::fs::create_dir_all(git.join("refs/heads")).unwrap();
    std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        git.join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\
         [remote \"origin\"]\n\turl = git@github.com:example-org/public-repo.git\n",
    )
    .unwrap();
    let harnesses: BTreeSet<String> = ["omp".to_owned()].into_iter().collect();
    let gate = gate::Gate::new(harnesses, Profile::Strict, BTreeSet::new())
        .unwrap()
        .with_credentials([CredentialFamilyV1::GitHttps].into_iter().collect());
    gate::write(&guard_home, &gate).unwrap();
    let reply = open_session(
        &guard_home,
        &Args(&args("omp", "strict-ssh", &workspace, &guard_home)),
    )
    .unwrap();
    assert_eq!(reply["enabled"], json!(true));
    assert!(
        !reply["git_ssh_hosts"].as_array().unwrap().is_empty(),
        "{reply}"
    );
}

#[test]
fn a_changed_default_region_rebuilds_the_session() {
    let guard_home = temp_home("egress-region");
    let workspace = guard_home.join("work");
    std::fs::create_dir_all(guard_home.join(".aws")).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(
        guard_home.join(".aws/credentials"),
        "[default]\naws_access_key_id = GUARDTESTKEYID0001\naws_secret_access_key = synthetic-secret-value\n",
    )
    .unwrap();
    let region = |name: &str| {
        std::fs::write(
            guard_home.join(".aws/config"),
            format!("[default]\nregion = {name}\n"),
        )
        .unwrap();
    };
    region("eu-west-2");
    let harnesses: BTreeSet<String> = ["omp".to_owned()].into_iter().collect();
    let families: BTreeSet<CredentialFamilyV1> =
        [CredentialFamilyV1::CloudCli].into_iter().collect();
    let gate = gate::Gate::new(harnesses, Profile::Standard, BTreeSet::new())
        .unwrap()
        .with_credentials(families);
    gate::write(&guard_home, &gate).unwrap();
    let open = || {
        open_session(
            &guard_home,
            &Args(&args("omp", "a", &workspace, &guard_home)),
        )
        .unwrap()
    };
    let first = open();
    assert_eq!(first["cloud_region"], "eu-west-2");
    assert_eq!(first["proxy_url"], open()["proxy_url"]);
    region("ap-south-1");
    let moved = open();
    assert_eq!(moved["cloud_region"], "ap-south-1");
    assert_ne!(first["proxy_url"], moved["proxy_url"]);
}
