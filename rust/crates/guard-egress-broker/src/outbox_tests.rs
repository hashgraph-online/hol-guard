use std::path::Path;

use super::*;
use crate::outbox_wire::{read_push, write_pkt};

/// A repository path that is absolute here: Windows needs a drive for that.
fn local_repository(name: &str) -> PinnedRemote {
    let root = if cfg!(windows) { "C:" } else { "" };
    PinnedRemote::local(Path::new(&format!("{root}/srv/example/{name}"))).unwrap()
}

fn outbox(remotes: Vec<PinnedRemote>) -> Outbox {
    Outbox::new(
        OutboxConfig {
            staging: std::env::temp_dir().join("unused-outbox-staging"),
            git: "git".into(),
            remotes,
            protected: Vec::new(),
        },
        None,
    )
}

#[test]
fn a_code_host_path_is_pinned_only_when_configured() {
    let pinned = PinnedRemote::https("git.example.test", "/example-org/app").unwrap();
    let local = local_repository("app.git");
    let outbox = outbox(vec![pinned.clone(), local.clone()]);
    let (named, is_pinned) = outbox
        .https("GIT.example.test", "/example-org/app.git")
        .unwrap();
    assert!(is_pinned);
    assert_eq!(named, pinned);
    // A path in another case may be another repository on the host.
    let (_, is_pinned) = outbox
        .https("git.example.test", "/Example-Org/app.git")
        .unwrap();
    assert!(!is_pinned);
    let (_, is_pinned) = outbox
        .https("git.example.test", "/example-org/other.git")
        .unwrap();
    assert!(!is_pinned);
    assert!(outbox
        .https("git.example.test", "/example-org/../app")
        .is_none());
    assert_eq!(outbox.local(&local.id), Some(&local));
    // A code-host id never names a local repository.
    assert_eq!(outbox.local(&pinned.id), None);
    assert!(format!("{outbox:?}").contains("Outbox"));
}

fn push_body(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let line = format!(
        "{} {} {name}\0report-status\n",
        "1".repeat(40),
        "2".repeat(40)
    );
    write_pkt(&mut out, line.as_bytes());
    out.extend_from_slice(b"0000PACK");
    out
}

#[test]
fn the_effect_key_ignores_the_payload_and_the_digest_does_not() {
    let remote = PinnedRemote::https("git.example.test", "/example-org/app").unwrap();
    let body = push_body("refs/heads/main");
    let push = read_push(&body).unwrap();
    let (key, digest, _) = effect(PushClass::Force, &remote, &push, &"a".repeat(64)).unwrap();
    let (same_key, other_digest, _) =
        effect(PushClass::Force, &remote, &push, &"b".repeat(64)).unwrap();
    assert_eq!(key, same_key);
    assert_ne!(digest, other_digest);
    let (routine_key, _, _) = effect(PushClass::Routine, &remote, &push, &"a".repeat(64)).unwrap();
    assert_ne!(key, routine_key);
    let other_body = push_body("refs/heads/feature/item");
    let other = read_push(&other_body).unwrap();
    let (other_key, _, _) = effect(PushClass::Force, &remote, &other, &"a".repeat(64)).unwrap();
    assert_ne!(key, other_key);
    let local = local_repository("app.git");
    let (local_key, _, _) = effect(PushClass::Force, &local, &push, &"a".repeat(64)).unwrap();
    assert_ne!(key, local_key);
}

#[test]
fn a_plain_answer_has_no_effect() {
    let answer = Answer::plain(502, "no\n");
    assert_eq!(answer.status, 502);
    assert!(answer.class.is_none() && answer.digest.is_none());
    assert_eq!(answer.body, b"no\n");
}

#[test]
fn the_last_owner_of_an_outbox_removes_its_staging() {
    let root = tempfile::tempdir().unwrap();
    let staging = root.path().join("session-1");
    std::fs::create_dir_all(staging.join("remote")).unwrap();
    let outbox = Arc::new(Outbox::new(
        OutboxConfig {
            staging: staging.clone(),
            git: "git".into(),
            remotes: Vec::new(),
            protected: Vec::new(),
        },
        None,
    ));
    let connection = outbox.clone();
    drop(outbox);
    assert!(staging.join("remote").is_dir());
    drop(connection);
    assert!(!staging.exists());
}
