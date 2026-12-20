use super::*;

#[test]
fn binds_the_acked_snapshot_to_the_current_vault_key() {
    use crate::encrypted_secret_store::EncryptedFileSecretStore;
    use crate::policy_integrity_resolver::{
        build_scoped_secret_ref, FALLBACK_PREFERENCE_PREFIX, POLICY_INTEGRITY_KEY_REF,
    };
    use base64ct::{Base64UrlUnpadded, Encoding};

    let home = crate::grok_executable_paths::strip_verbatim(
        test_root("vault-postures").canonicalize().unwrap(),
    );
    let master = [17_u8; 32];
    let verifier = guard_policy_snapshot::derive_verifier_key(&master);
    let snapshot = signed_snapshot(5, &verifier, &home);
    write_posture_state(&home, &snapshot, &verifier, None);
    let request = serde_json::to_vec(&json!({"guard_home": home})).unwrap();
    assert_eq!(
        vault_acked_binding_command(&request).unwrap(),
        json!({"key_unavailable": true})
    );
    assert!(!home.join("secrets").exists());

    let mut vault = EncryptedFileSecretStore::new(&home);
    let reference = build_scoped_secret_ref(POLICY_INTEGRITY_KEY_REF, &home);
    vault
        .set_secret(&reference, &Base64UrlUnpadded::encode_string(&master))
        .unwrap();
    assert_eq!(
        vault_acked_binding_command(&request).unwrap()["binding"]["generation"],
        snapshot.generation
    );
    let mirrored = serde_json::to_vec(&json!({
        "guard_home": home,
        "require_vault_preference": true,
    }))
    .unwrap();
    assert_eq!(
        vault_acked_binding_command(&mirrored).unwrap(),
        json!({"key_unavailable": true})
    );
    vault
        .set_secret(&format!("{FALLBACK_PREFERENCE_PREFIX}{reference}"), "1")
        .unwrap();
    assert_eq!(
        vault_acked_binding_command(&mirrored).unwrap()["binding"]["generation"],
        snapshot.generation
    );
    vault
        .set_secret(&reference, &Base64UrlUnpadded::encode_string(&[18_u8; 32]))
        .unwrap();
    assert_eq!(
        vault_acked_binding_command(&request).unwrap(),
        json!({"binding": null})
    );
}
