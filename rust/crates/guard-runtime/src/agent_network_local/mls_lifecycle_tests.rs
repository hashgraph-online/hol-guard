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
        mls_received_updates: Vec::new(),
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

#[test]
fn applied_mls_update_can_be_acknowledged_after_local_restart() {
    let owner_home = tempfile::tempdir().unwrap();
    let recipient_home = tempfile::tempdir().unwrap();
    let (status, created) =
        super::super::core::create_enabled(owner_home.path(), &json!({"display_name":"Test"}));
    assert_eq!(status, 201);
    let network_id = created["network_id"].as_str().unwrap();
    let owner_state = load(owner_home.path());
    let mut network = owner_state.networks[0].clone();
    let signer = owner_signer(&owner_state, &network).unwrap();
    let mut owner = restore_group(&owner_state, network_id).unwrap();

    let mut recipient_state = super::super::core::fresh();
    let recipient = LocalMlsMember::new(recipient_state.device_key_id.as_bytes()).unwrap();
    let recipient_package = recipient.key_package().unwrap();
    let (_, welcome) = owner
        .add_member_with_commit(recipient_package.key_package())
        .unwrap();
    let recipient_group = join_group_from_serialized(
        recipient,
        &welcome,
        network_id.as_bytes(),
        &owner.serialized_ratchet_tree().unwrap(),
    )
    .unwrap();
    network.mls_snapshot = Some(encode(&recipient_group.snapshot().unwrap()));
    recipient_state.networks.push(network);
    save(recipient_home.path(), &recipient_state).unwrap();

    let newcomer = LocalMlsMember::new(b"test-third-member").unwrap();
    let package = newcomer.key_package().unwrap();
    let (commit, _) = owner.add_member_with_commit(package.key_package()).unwrap();
    let payload = json!({
        "network_id": network_id,
        "commit": encode(&commit),
        "mls_commit_signature": sign_owner_mls(&signer, network_id, &[&commit]),
    });
    let (status, first) = apply_membership_update(recipient_home.path(), &payload);
    assert_eq!(status, 202, "{first}");
    assert_eq!(first["mls_epoch"], owner.current_epoch());
    assert_eq!(first["deduplicated"], false);
    let (status, retry) = apply_membership_update(recipient_home.path(), &payload);
    assert_eq!(status, 202, "{retry}");
    assert_eq!(retry["mls_epoch"], first["mls_epoch"]);
    assert_eq!(retry["deduplicated"], true);

    let mut altered = payload;
    altered["mls_commit_signature"] = json!(encode(&[0; 64]));
    assert_eq!(
        apply_membership_update(recipient_home.path(), &altered).0,
        403
    );
}
