use super::*;

#[test]
fn mls_material_is_bound_to_the_network_owner_and_wire_bytes() {
    let mut state = super::super::core::fresh();
    let owner_public_key = super::super::core::invite_public_key(&state.device_secret);
    let mut network = Network {
        network_id: "network-qualification".into(),
        display_name: "Qualification".into(),
        created_at: super::super::core::now(),
        owner_public_key,
        owner_fingerprint_sha256: None,
        mls_snapshot: None,
        mls_removal_receipts: Vec::new(),
        mls_add_updates: Vec::new(),
    };
    let owner = owner_signer(&state, &network).unwrap();
    let invite_id = b"invite-qualification";
    let welcome = b"welcome";
    let tree = b"ratchet tree";
    let artifacts: &[&[u8]] = &[invite_id, welcome, tree];
    let signature = owner.sign(&owner_mls_signing_bytes(&network.network_id, artifacts));
    assert!(owner_mls_signature_valid(
        &network,
        artifacts,
        signature.as_ref()
    ));
    assert!(!owner_mls_signature_valid(
        &network,
        &[welcome],
        signature.as_ref()
    ));
    assert!(!owner_mls_signature_valid(
        &network,
        &[invite_id, tree, welcome],
        signature.as_ref()
    ));
    assert!(!owner_mls_signature_valid(
        &network,
        &[invite_id, welcome, b"another tree"],
        signature.as_ref()
    ));
    assert!(!owner_mls_signature_valid(
        &network,
        &[b"other-invite", welcome, tree],
        signature.as_ref()
    ));
    network.network_id = "different-network".into();
    assert!(!owner_mls_signature_valid(
        &network,
        artifacts,
        signature.as_ref()
    ));
    state.device_secret = super::super::core::fresh().device_secret.clone();
    assert_eq!(owner_signer(&state, &network).err().unwrap().0, 403);
}
