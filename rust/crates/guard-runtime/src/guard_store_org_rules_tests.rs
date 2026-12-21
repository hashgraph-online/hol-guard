//! The unattended release by a signed organization rule, end to end through
//! the store-backed releaser (GSR-T077). The fixtures are signed by a
//! throwaway administrator key that exists nowhere in the repository.

use std::path::Path;

use base64ct::{Base64UrlUnpadded, Encoding};
use guard_contracts::{
    EffectBindingV1, EffectClassId, EffectPreviewV1, EffectReviewKindV1, EffectTier, Sha256Hex,
};
use guard_egress_broker::{EffectRelease, HeldEffect, Release};
use guard_policy_bundle::keys::{load_keys, Key};
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::*;
use crate::encrypted_secret_store::EncryptedFileSecretStore;
use crate::guard_store_effect_ops::StoreRelease;
use crate::policy_integrity_resolver::{build_scoped_secret_ref, POLICY_INTEGRITY_KEY_REF};

const PAYLOAD_OK: &str = r#"{"workspaceId":"ws-synthetic","rules":[{"id":"rule-draft","classes":["cloud.draft.held"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"},{"id":"rule-force","classes":["git.push.force"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"},{"id":"rule-unknown","classes":["unknown"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"},{"id":"rule-denied","classes":["git.push.known-secret"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2027-01-01T00:00:00Z"}]}"#;
const SIGNATURE_OK: &str = "EcEzBz2/PX8AxMZvmMxLaOo91rGMX4QNfqAOXIDUdGetKxUFBo6xnNmVWeExwDD6eozjvlKv93ebFhDtKou8f1+n16c7rmQg8QQWNrpABEF3K96Kd/aKff/t5QaE/Z8pqAX7HGMBVJibVms8bFrbzgYVYljBDOJoDp67uS48xL2O1eD7gufAlDTl3uzip2SMjxikOhOFTYVhPmwjTpiL6AqeL4319amip+BLLnFSEMbMRn0t7XCmuPXLFU8/xkbbdbh4HRh5+2gjQ/00MIKtqqCoGGRHAElEd2VwDDVh4qavw/TdSVA0wgbU2fZUHEElWOg02+KRrZsCtnGRk+Ayfw==";
const PAYLOAD_EXPIRED: &str = r#"{"workspaceId":"ws-synthetic","rules":[{"id":"rule-old","classes":["cloud.draft.held"],"targetDigests":["1111111111111111111111111111111111111111111111111111111111111111"],"notBefore":"2026-12-01T00:00:00Z","expiresAt":"2026-12-10T00:00:00Z"}]}"#;
const SIGNATURE_EXPIRED: &str = "RiC6sa+eB5CWgEBrAVcOxUx5kdeG3SSu/DhMue9wQUyRM/J+ReO0q5UIsx63chv09ZsFqDK50Ygrxv9mpyB1MTtIxZS1i1Yv1PqkiJzNEAQYaye02OA5eOqlnD8JuD+dfq8uP2nYvaS8B8hCYxCOtmkj8hWwxEEY6AKdenwhaAkEpHIii/epT331Ezqv2nAhmc12dp+GuseTtByUyL3vfCILguNvRkPZRL9+QjwWH2g6N7Y1oByrZ2F2sUsnYZJgb7k6kaQBE0FaVzvYIEhf9nO7KKPN9U7tWYN9+/kCwurZH1NKw1cI4Eot3zoqCKjvxA4NPS9Fj/wWhqUn/VbVSQ==";
const PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnHp3RbeRMVW4icfmYIZk\n8W5nwmNVegNjDTy73dvSFM4sfYQAXu91XsLV5VUHN1QT42yCjI+cF0NhVIdWu1Ac\nlVuV1P95jUqJ96LOueEnz9UfJWiQThlil3bw6O/ZzgZUM7Bj/r9mccGFiYZ4WHvI\nT5S6L0z/g0vIny1EiaKtxxh0e5HS3+EbB/dsAtZCurCeWNEaU28dnBtgJUINRdNk\nWka/f7hUx6eQfKc21gw1d+KiD7/fkOQa9Vbft2oSQmCY5QkmOFAtRQOtRoIisDlT\nFEYaAJB+UTjCkwovy10qM1UoHT0u8i8lJublup/+gH0zFKUlDOihjuduK8rs/JjP\n2QIDAQAB\n-----END PUBLIC KEY-----\n";

const TARGET: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_TARGET: &str = "2222222222222222222222222222222222222222222222222222222222222222";

/// 2026-12-21T12:00:00Z, inside the fixtures' window.
const NOW: f64 = 1_797_854_400.0;

fn anchored() -> Vec<Key> {
    let pem = PUBLIC_KEY_PEM.trim();
    let keyring = json!([{
        "keyId": "org-admin-1",
        "publicKeyPem": pem,
        "fingerprintSha256": hex::encode(Sha256::digest(pem.as_bytes())),
        "state": "active",
        "purpose": "policy_bundle",
        "workspaceId": "ws-synthetic",
    }]);
    load_keys(&keyring, false).expect("keyring")
}

/// A Guard home with the integrity key and an event log.
fn home(events: bool) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    let directory = home.path().canonicalize().unwrap();
    let key: Vec<u8> = (0u8..32).collect();
    let key_ref = build_scoped_secret_ref(POLICY_INTEGRITY_KEY_REF, &directory);
    let mut vault = EncryptedFileSecretStore::new(&directory);
    vault
        .set_secret(&key_ref, &Base64UrlUnpadded::encode_string(&key))
        .unwrap();
    vault
        .set_secret(&format!("hol-guard:fallback-preferred:{key_ref}"), "1")
        .unwrap();
    if events {
        Connection::open(directory.join("guard.db"))
            .unwrap()
            .execute_batch(
                "create table guard_events (event_id integer primary key autoincrement, \
                 event_name text not null, payload_json text not null, \
                 occurred_at text not null);",
            )
            .unwrap();
    }
    home
}

fn write_rules(home: &Path, payload: &str, signature: &str) {
    let document = json!({
        "schema": "guard.organization-effect-rules.v1",
        "keyId": "org-admin-1",
        "signature": signature,
        "payload": payload,
    });
    std::fs::write(home.join(RULES_FILE), document.to_string()).unwrap();
}

fn held(class: &str, key: &str, tier: EffectTier) -> HeldEffect {
    let class = EffectClassId::try_from(class.to_owned()).unwrap();
    HeldEffect {
        session: "session-a".to_owned(),
        kind: EffectReviewKindV1::Held,
        tier,
        binding: EffectBindingV1 {
            class,
            key: Sha256Hex::try_from(key.to_owned()).unwrap(),
            digest: Sha256Hex::try_from("3".repeat(64)).unwrap(),
        },
        preview: EffectPreviewV1::bounded("synthetic-service", "draft", &[]),
    }
}

fn unattended(home: &Path) -> StoreRelease {
    StoreRelease::new(home)
        .with_unattended(true)
        .pinned(anchored(), NOW)
}

fn events(home: &Path) -> Vec<Value> {
    let connection = Connection::open(home.join("guard.db")).unwrap();
    let mut statement = connection
        .prepare("select payload_json from guard_events where event_name = ?")
        .unwrap();
    statement
        .query_map([EVENT], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|text| serde_json::from_str(&text.unwrap()).unwrap())
        .collect()
}

#[test]
fn a_signed_rule_releases_an_unattended_host_and_the_audit_names_it() {
    let home = home(true);
    write_rules(home.path(), PAYLOAD_OK, SIGNATURE_OK);
    let effect = held("cloud.draft.held", TARGET, EffectTier::HeldCrossing);
    assert_eq!(unattended(home.path()).release(&effect), Release::Rule);
    let recorded = events(home.path());
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0]["rule_id"], "rule-draft");
    assert_eq!(recorded[0]["signing_key_id"], "org-admin-1");
    assert_eq!(recorded[0]["effect_class"], "cloud.draft.held");
    assert_eq!(recorded[0]["effect_key"], TARGET);
}

#[test]
fn an_attended_host_never_uses_a_signed_rule() {
    let home = home(true);
    write_rules(home.path(), PAYLOAD_OK, SIGNATURE_OK);
    let effect = held("cloud.draft.held", TARGET, EffectTier::HeldCrossing);
    let attended = StoreRelease::new(home.path()).pinned(anchored(), NOW);
    assert_eq!(attended.release(&effect), Release::Ask);
    assert!(events(home.path()).is_empty());
}

#[test]
fn an_unattended_host_stays_refused_where_no_verified_rule_covers_the_effect() {
    let home = home(true);
    write_rules(home.path(), PAYLOAD_OK, SIGNATURE_OK);
    let covered = |class: &str, key: &str, tier: EffectTier| {
        unattended(home.path()).release(&held(class, key, tier))
    };
    // Another target, a class the rule does not name, a class the table
    // does not let any rule release, `unknown`, and a denied effect.
    assert_eq!(
        covered("cloud.draft.held", OTHER_TARGET, EffectTier::HeldCrossing),
        Release::Ask
    );
    assert_eq!(
        covered("cloud.update.held", TARGET, EffectTier::HeldCrossing),
        Release::Ask
    );
    assert_eq!(
        covered("git.push.force", TARGET, EffectTier::HeldCrossing),
        Release::Ask
    );
    assert_eq!(
        covered("unknown", TARGET, EffectTier::HeldCrossing),
        Release::Ask
    );
    assert_eq!(
        covered("git.push.known-secret", TARGET, EffectTier::Denied),
        Release::Ask
    );
    assert!(events(home.path()).is_empty());
}

#[test]
fn a_rule_that_does_not_verify_or_has_lapsed_releases_nothing() {
    let effect = held("cloud.draft.held", TARGET, EffectTier::HeldCrossing);
    let home = home(true);
    // Altered after it was signed.
    write_rules(
        home.path(),
        &PAYLOAD_OK.replace(TARGET, OTHER_TARGET),
        SIGNATURE_OK,
    );
    let other = held("cloud.draft.held", OTHER_TARGET, EffectTier::HeldCrossing);
    assert_eq!(unattended(home.path()).release(&other), Release::Ask);
    // Unsigned.
    write_rules(home.path(), PAYLOAD_OK, "");
    assert_eq!(unattended(home.path()).release(&effect), Release::Ask);
    // Expired.
    write_rules(home.path(), PAYLOAD_EXPIRED, SIGNATURE_EXPIRED);
    assert_eq!(unattended(home.path()).release(&effect), Release::Ask);
    // Signed by a key the machine does not anchor.
    write_rules(home.path(), PAYLOAD_OK, SIGNATURE_OK);
    let unanchored = StoreRelease::new(home.path())
        .with_unattended(true)
        .pinned(Vec::new(), NOW);
    assert_eq!(unanchored.release(&effect), Release::Ask);
    // No file at all.
    std::fs::remove_file(home.path().join(RULES_FILE)).unwrap();
    assert_eq!(unattended(home.path()).release(&effect), Release::Ask);
    assert!(events(home.path()).is_empty());
}

#[test]
fn a_release_the_store_cannot_record_is_refused() {
    let home = home(false);
    write_rules(home.path(), PAYLOAD_OK, SIGNATURE_OK);
    let effect = held("cloud.draft.held", TARGET, EffectTier::HeldCrossing);
    assert_eq!(unattended(home.path()).release(&effect), Release::Ask);
}

#[cfg(unix)]
#[test]
fn a_linked_rules_file_is_not_read() {
    let home = home(true);
    let elsewhere = tempfile::tempdir().unwrap();
    write_rules(elsewhere.path(), PAYLOAD_OK, SIGNATURE_OK);
    std::os::unix::fs::symlink(
        elsewhere.path().join(RULES_FILE),
        home.path().join(RULES_FILE),
    )
    .unwrap();
    let effect = held("cloud.draft.held", TARGET, EffectTier::HeldCrossing);
    assert_eq!(unattended(home.path()).release(&effect), Release::Ask);
}

#[cfg(unix)]
#[test]
fn a_named_pipe_in_place_of_the_rules_file_is_refused_without_waiting() {
    let home = home(true);
    let made = std::process::Command::new("mkfifo")
        .arg(home.path().join(RULES_FILE))
        .status()
        .unwrap();
    assert!(made.success());
    // With no writer, a blocking open would never return.
    assert!(read_document(home.path()).is_none());
    let effect = held("cloud.draft.held", TARGET, EffectTier::HeldCrossing);
    assert_eq!(unattended(home.path()).release(&effect), Release::Ask);
}
