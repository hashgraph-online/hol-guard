use super::*;
use base64ct::{Base64, Encoding};
use guard_command::supply_chain_bundle::{canonical_supply_chain_bundle_payload, now_seconds};
use guard_contracts::{
    PreToolActionTypeV1, PreToolActionV1, PreToolOperationV1, PRE_TOOL_ACTION_V1_SCHEMA,
};
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use rsa::pss::BlindedSigningKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::RsaPrivateKey;
use serde_json::json;
use sha2::{Digest, Sha256};

const ASKED: &str = "blood pkg add https://github.com/example-org/asked --tag v1.0.0";
const STOPPED: &str = "blood pkg add https://github.com/example-org/stopped --tag v1.0.0";
const ORDINARY: &str = "blood pkg add https://github.com/example-org/ordinary --tag v1.0.0";

/// A Guard home of a signed-in workspace that holds a signed Blood index.
fn home() -> tempfile::TempDir {
    let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).unwrap();
    let pem = key
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let mut facts = vec![Vec::<u8>::new(); 256];
    let mut problems = serde_json::Map::new();
    for (name, answer) in [("asked", "ask"), ("stopped", "stop"), ("ordinary", "")] {
        let digest = Sha256::digest(format!("example-org/{name}\0\0v1.0.0").as_bytes());
        facts[usize::from(digest[0])].extend([&digest[..16], &[0, 0, 0, 1, 1]].concat());
        if !answer.is_empty() {
            problems.insert(
                hex::encode(digest),
                json!([answer, format!("Reason of {name}.")]),
            );
        }
    }
    let facts: Vec<_> = facts.iter().map(|b| Base64::encode_string(b)).collect();
    let now = now_seconds() as u64;
    let payload = json!({
        "schema": "hol.blood-signed-index.v1",
        "issuedAt": now - 1,
        "expiresAt": now + 3600,
        "keyId": "blood-hook-fixture",
        "index": {
            "schema": "blood-package-index.v1",
            "packages": [],
            "releases": {"facts": facts, "problems": problems},
        },
    });
    let bytes = canonical_supply_chain_bundle_payload(payload.as_object().unwrap());
    let signature = BlindedSigningKey::<Sha256>::new_with_salt_len(key, 222)
        .sign_with_rng(&mut rsa::rand_core::OsRng, &bytes);
    let index = json!({
        "payload": payload,
        "payloadHash": hex::encode(Sha256::digest(&bytes)),
        "signatureAlgorithm": "rsa-pss-sha256",
        "signature": Base64::encode_string(&signature.to_bytes()),
    });
    let keyring = json!({"workspace_id": "workspace-alpha", "keys": [{
        "keyId": "blood-hook-fixture",
        "publicKeyPem": pem,
        "fingerprintSha256": hex::encode(Sha256::digest(pem.trim().as_bytes())),
        "state": "active",
        "validUntil": null,
    }]});

    let home = tempfile::tempdir().unwrap();
    let store = rusqlite::Connection::open(home.path().join(STORE_FILE_NAME)).unwrap();
    store
        .execute_batch("create table sync_state (state_key text primary key, payload_json text)")
        .unwrap();
    for (name, value) in [
        (
            "oauth_local_credentials",
            json!({"workspace_id": "workspace-alpha"}),
        ),
        ("supply_chain_bundle_keyring", keyring),
        (guard_command::blood_index::CACHE_KEY, index),
    ] {
        store
            .execute(
                "insert into sync_state values (?1, ?2)",
                [name, &value.to_string()],
            )
            .unwrap();
    }
    home
}

fn result(minimum_action: &str) -> PreToolResultV1 {
    let held = minimum_action != "allow";
    PreToolResultV1 {
        schema: "guard-pre-tool-result.v1".into(),
        version: 1,
        authority: "rust".into(),
        action: PreToolActionV1 {
            schema: PRE_TOOL_ACTION_V1_SCHEMA.into(),
            version: 1,
            harness: "claude-code".into(),
            event: "PreToolUse".into(),
            action_type: PreToolActionTypeV1::Command,
            operation: PreToolOperationV1::Execute,
            bounded: true,
            sensitive_target: false,
        },
        decision: if held { "deny" } else { "allow" }.into(),
        policy_action: minimum_action.into(),
        minimum_action: minimum_action.into(),
        reason_code: "native_test".into(),
        reason: "Another reason.".into(),
        explicitly_benign: !held,
        command_extensions: None,
        prompt_risk_classes: Vec::new(),
    }
}

fn judged(home: &std::path::Path, command: &str, before: &str) -> PreToolResultV1 {
    judged_as(home, json!({"tool_input": {"command": command}}), before)
}

fn judged_as(home: &std::path::Path, payload: Value, before: &str) -> PreToolResultV1 {
    let envelope = serde_json::from_value(json!({
        "schema": "guard-hook-envelope.v2",
        "harness": "claude-code",
        "event": "PreToolUse",
        "raw_payload": payload,
        "policy_generation": 0,
        "policy_snapshot": {},
        "source": {"home_dir": "/home/user", "guard_home": home.to_str().unwrap()},
    }))
    .unwrap();
    apply(&envelope, None, result(before))
}

#[test]
fn an_allowed_tool_still_asks_about_a_known_problem() {
    let home = home();
    for (command, action, code, reason) in [
        (ASKED.to_owned(), "review", REVIEW, "Reason of asked."),
        (STOPPED.to_owned(), "block", STOP, "Reason of stopped."),
        (
            format!("{ORDINARY} && {STOPPED}"),
            "block",
            STOP,
            "Reason of stopped.",
        ),
        (
            format!("blood pkg remove old && {ASKED}"),
            "review",
            REVIEW,
            "Reason of asked.",
        ),
    ] {
        let judged = judged(home.path(), &command, "allow");
        assert_eq!(judged.minimum_action, action, "{command}");
        assert_eq!(judged.reason_code, code, "{command}");
        assert_eq!(judged.decision, "deny", "{command}");
        assert!(
            judged.reason.contains(reason),
            "{command}: {}",
            judged.reason
        );
    }
}

#[test]
fn ordinary_blood_work_is_left_alone() {
    let home = home();
    for command in [
        ORDINARY,
        "blood pkg add https://github.com/example-org/never-seen --tag v1.0.0",
        "blood pkg remove stopped",
        "blood pkg fetch",
        "blood test",
    ] {
        assert_eq!(
            judged(home.path(), command, "allow"),
            result("allow"),
            "{command}"
        );
    }
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(judged(empty.path(), STOPPED, "allow"), result("allow"));
}

#[test]
fn a_call_already_held_keeps_its_hold_and_names_the_package_problem() {
    let home = home();
    let held = judged(home.path(), ASKED, "review");
    assert_eq!(held.minimum_action, "review");
    assert!(held.reason.contains("Reason of asked."), "{}", held.reason);
    // A saved grant for the other hold must not lift this one.
    assert_eq!(held.reason_code, REVIEW);
    assert_eq!(judged(home.path(), STOPPED, "block"), result("block"));
}

#[test]
fn the_spelling_of_the_command_does_not_hide_the_package() {
    let home = home();
    let address = "https://github.com/example-org/stopped --tag v1.0.0";
    for command in [
        format!("bl\"oo\"d p'k'g add {address}"),
        format!("blo\\od pk\\g add {address}"),
        format!("blood pk\\\ng add {address}"),
    ] {
        let judged = judged(home.path(), &command, "allow");
        assert_eq!(judged.reason_code, STOP, "{command}");
    }
    let other = json!({"tool_name": "shell", "tool_input": {"cmd": STOPPED}});
    assert_eq!(judged_as(home.path(), other, "allow").reason_code, STOP);
}
