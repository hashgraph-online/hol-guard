use guard_contracts::PresenceChallengeV1;
use serde_json::Map;

use super::*;
use crate::guard_store_presence::tests::Device;

const NOW: &str = "2026-12-14T12:00:00+00:00";

fn open() -> Connection {
    Connection::open_in_memory().unwrap()
}

fn args(pairs: &[(&str, Value)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), value.clone()))
        .collect()
}

fn enroll_with(connection: &Connection, device: &Device, presence: Option<Value>) -> Value {
    let mut map = args(&[
        ("public_key", json!(device.public_key())),
        ("label", json!("Paired phone")),
        ("now", json!(NOW)),
    ]);
    if let Some(presence) = presence {
        map.insert("presence".to_owned(), presence);
    }
    enroll(connection, &Args(&map)).unwrap()
}

fn challenge_for(connection: &Connection, device: &Device) -> Value {
    let map = args(&[("public_key", json!(device.public_key()))]);
    enroll_challenge(connection, &Args(&map)).unwrap()
}

fn sign(device: &Device, device_id: &str, challenge: &Value) -> Value {
    let challenge: PresenceChallengeV1 =
        serde_json::from_value(challenge["challenge"].clone()).unwrap();
    serde_json::to_value(device.sign(device_id, &challenge, unix_now().unwrap())).unwrap()
}

#[test]
fn the_first_device_is_pinned_without_an_assertion() {
    let connection = open();
    let desktop = Device::new();
    assert_eq!(
        challenge_for(&connection, &desktop),
        json!({ "challenge": null, "presenceRequired": false })
    );
    let enrolled = enroll_with(&connection, &desktop, None);
    assert_eq!(enrolled["enrolled"], json!(true));
    let listed = devices(&connection).unwrap();
    assert_eq!(listed["devices"][0]["deviceId"], enrolled["deviceId"]);
    assert!(listed["devices"][0].get("publicKey").is_none());
}

#[test]
fn a_second_device_needs_an_assertion_from_a_pinned_one_for_that_key() {
    let connection = open();
    let desktop = Device::new();
    let desktop_id = enroll_with(&connection, &desktop, None)["deviceId"]
        .as_str()
        .unwrap()
        .to_owned();
    let phone = Device::new();
    assert_eq!(
        enroll_with(&connection, &phone, None),
        json!({ "enrolled": false, "error": "presence_required" })
    );
    // An assertion the new key signed for itself proves nothing.
    let challenge = challenge_for(&connection, &phone);
    assert_eq!(challenge["presenceRequired"], json!(true));
    let own = sign(&phone, &desktop_id, &challenge);
    assert_eq!(
        enroll_with(&connection, &phone, Some(own))["error"],
        json!("presence_signature")
    );
    // An assertion for another key does not pin this one.
    let other = Device::new();
    let elsewhere = sign(&desktop, &desktop_id, &challenge_for(&connection, &other));
    assert_eq!(
        enroll_with(&connection, &phone, Some(elsewhere))["error"],
        json!("presence_mismatch")
    );
    assert_eq!(
        devices(&connection).unwrap()["devices"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let confirmed = sign(&desktop, &desktop_id, &challenge);
    let enrolled = enroll_with(&connection, &phone, Some(confirmed.clone()));
    assert_eq!(enrolled["enrolled"], json!(true), "{enrolled}");
    // The challenge is spent: the assertion pins nothing a second time.
    let third = Device::new();
    assert_eq!(
        enroll_with(&connection, &third, Some(confirmed))["error"],
        json!("presence_challenge_unknown")
    );
}

#[test]
fn a_malformed_key_or_label_pins_nothing() {
    let connection = open();
    for (key, label) in [
        ("not-a-key", "Desktop"),
        (&Device::new().public_key()[..], ""),
        (&Device::new().public_key()[..], "line\nbreak"),
    ] {
        let map = args(&[
            ("public_key", json!(key)),
            ("label", json!(label)),
            ("now", json!(NOW)),
        ]);
        let refused = enroll(&connection, &Args(&map)).unwrap();
        assert_eq!(refused["enrolled"], json!(false), "{key} {label}");
    }
    assert!(devices(&connection).unwrap()["devices"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn a_revoked_device_is_listed_as_revoked() {
    let connection = open();
    let first = Device::new();
    let id = enroll_with(&connection, &first, None)["deviceId"].clone();
    let map = args(&[("device_id", id.clone()), ("now", json!(NOW))]);
    // The only device is kept.
    assert_eq!(
        revoke(&connection, &Args(&map)).unwrap(),
        json!({ "revoked": false, "error": "presence_last_device" })
    );
    let second = Device::new();
    let challenge = challenge_for(&connection, &second);
    let signed = sign(&first, id.as_str().unwrap(), &challenge);
    assert_eq!(
        enroll_with(&connection, &second, Some(signed))["enrolled"],
        json!(true)
    );
    assert_eq!(
        revoke(&connection, &Args(&map)).unwrap(),
        json!({ "revoked": true })
    );
    assert_eq!(
        revoke(&connection, &Args(&map)).unwrap(),
        json!({ "revoked": false })
    );
    let listed = devices(&connection).unwrap();
    let revoked = listed["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|device| device["deviceId"] == id)
        .unwrap();
    assert_eq!(revoked["revokedAt"], json!(NOW));
}

#[test]
fn an_install_whose_devices_are_all_revoked_never_pins_on_the_gate_alone() {
    let connection = open();
    let first = Device::new();
    let id = enroll_with(&connection, &first, None)["deviceId"]
        .as_str()
        .unwrap()
        .to_owned();
    // Revoked behind the store's back, as an older build could leave it.
    connection
        .execute(
            "update guard_presence_devices set revoked_at = ?1 where device_id = ?2",
            [NOW, id.as_str()],
        )
        .unwrap();
    let next = Device::new();
    assert_eq!(
        challenge_for(&connection, &next)["error"],
        json!("presence_recovery_required")
    );
    let refused = enroll_with(&connection, &next, None);
    assert_eq!(refused["enrolled"], json!(false));
    assert_eq!(refused["error"], json!("presence_recovery_required"));
}
