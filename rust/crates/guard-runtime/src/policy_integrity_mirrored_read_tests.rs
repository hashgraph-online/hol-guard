use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use guard_policy_snapshot::{canonical_json_bytes, derive_verifier_key, generation_floor_mac};
use serde_json::json;

use super::*;

fn fixture() -> (tempfile::TempDir, std::path::PathBuf, String) {
    let directory = tempfile::TempDir::new().unwrap();
    let home = directory.path().canonicalize().unwrap();
    let key_ref = build_scoped_secret_ref(POLICY_INTEGRITY_KEY_REF, &home);
    (directory, home, key_ref)
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn provision(home: &Path, material: &[u8; 32]) -> std::path::PathBuf {
    let state = home.join("native-runtime");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let verifier = derive_verifier_key(material);
    let marker = json!({
        "schema": "guard.native-command-control-authority.v1",
        "epoch": 1,
        "mutation_revision": 1,
        "authority_key_id": "0".repeat(64),
        "phase": "closed",
        "effective_digest": null,
        "recovery": null,
    });
    let (_, encoded) =
        crate::extension_control_authority_op::sign_command_marker_for_test(&marker, &verifier)
            .unwrap();
    private_file(&state.join(NATIVE_AUTHORITY_FILES[0]), &encoded);
    private_file(&state.join(NATIVE_AUTHORITY_FILES[1]), &verifier);
    state
}

fn legacy_floor(state: &Path, policy_key: &[u8; 32]) {
    let digest = "e".repeat(64);
    let floor = json!({
        "schema": "guard-policy-snapshot-generation-floor.v1",
        "generation": 2,
        "policy_digest": digest,
        "mac": generation_floor_mac(2, &digest, &derive_verifier_key(policy_key)),
    });
    private_file(
        &state.join(NATIVE_AUTHORITY_FILES[3]),
        &canonical_json_bytes(&floor).unwrap(),
    );
}

#[test]
fn an_authenticated_vault_preference_avoids_the_keyring() {
    let (_directory, home, key_ref) = fixture();
    let material = [21; 32];
    let mut vault = EncryptedFileSecretStore::new(&home);
    vault
        .set_secret(&key_ref, &URL_SAFE.encode(material))
        .unwrap();
    vault
        .set_secret(&format!("{FALLBACK_PREFERENCE_PREFIX}{key_ref}"), "1")
        .unwrap();
    let selected =
        existing_with_primary(&home, deadline(), |_, _| panic!("unexpected keyring read")).unwrap();
    assert!(crate::constant_time_eq(&selected.raw_key, &material));
}

#[test]
fn the_native_authority_selects_either_matching_copy_and_rejects_a_foreign_floor() {
    let (_directory, home, key_ref) = fixture();
    let material = [21; 32];
    let foreign = [22; 32];
    let state = provision(&home, &material);
    legacy_floor(&state, &material);
    let mut vault = EncryptedFileSecretStore::new(&home);
    vault
        .set_secret(&key_ref, &URL_SAFE.encode(material))
        .unwrap();
    let selected = existing_with_primary(&home, deadline(), |requested_ref, _| {
        assert_eq!(requested_ref, key_ref);
        Ok(Some(URL_SAFE.encode(foreign)))
    })
    .unwrap();
    assert!(crate::constant_time_eq(&selected.raw_key, &material));
    let selected =
        existing_with_primary(&home, deadline(), |_, _| Ok(Some("malformed".into()))).unwrap();
    assert!(crate::constant_time_eq(&selected.raw_key, &material));
    assert!(vault
        .get_existing_authenticated(&format!("{FALLBACK_PREFERENCE_PREFIX}{key_ref}"))
        .is_none());

    vault
        .set_secret(&key_ref, &URL_SAFE.encode(foreign))
        .unwrap();
    let primary = |_: &str, _: Instant| Ok(Some(URL_SAFE.encode(material)));
    let selected = existing_with_primary(&home, deadline(), primary).unwrap();
    assert!(crate::constant_time_eq(&selected.raw_key, &material));
    legacy_floor(&state, &foreign);
    assert!(existing_with_primary(&home, deadline(), primary).is_none());
}

#[test]
fn an_unarmed_home_reads_the_existing_keyring_key_without_writing_state() {
    let (_directory, home, key_ref) = fixture();
    let key = [21; 32];
    let material = existing_with_primary(&home, deadline(), |requested_ref, _| {
        assert_eq!(requested_ref, key_ref);
        Ok(Some(URL_SAFE.encode(key)))
    })
    .unwrap();
    assert!(crate::constant_time_eq(&material.raw_key, &key));
    assert!(fs::read_dir(home).unwrap().next().is_none());
}

#[test]
fn ambiguous_unarmed_copies_and_an_expired_read_are_refused() {
    let (_directory, home, key_ref) = fixture();
    let mut vault = EncryptedFileSecretStore::new(&home);
    vault
        .set_secret(&key_ref, &URL_SAFE.encode([21; 32]))
        .unwrap();
    assert!(existing_with_primary(&home, deadline(), |_, _| {
        Ok(Some(URL_SAFE.encode([22; 32])))
    })
    .is_none());
    assert!(existing_with_primary(&home, Instant::now(), |_, _| {
        panic!("expired request contacted the keyring")
    })
    .is_none());
}

#[test]
fn a_preference_change_during_the_lookup_is_refused() {
    let (_directory, home, key_ref) = fixture();
    let mut vault = EncryptedFileSecretStore::new(&home);
    vault
        .set_secret(&key_ref, &URL_SAFE.encode([21; 32]))
        .unwrap();
    assert!(existing_with_primary(&home, deadline(), |_, _| {
        vault
            .set_secret(&format!("{FALLBACK_PREFERENCE_PREFIX}{key_ref}"), "1")
            .unwrap();
        Ok(Some(URL_SAFE.encode([21; 32])))
    })
    .is_none());
}
