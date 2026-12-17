use super::*;
use crate::agent_network_local::broker::membership_outbox::queue_configured_membership;

#[test]
fn saved_join_request_cannot_authorize_a_second_cluster() {
    use super::super::core::{create_enabled, fresh, join_enabled};
    use openmls::prelude::tls_codec::Serialize as _;

    let guest = tempfile::tempdir().unwrap();
    let mut state = fresh();
    let member = LocalMlsMember::new(state.device_key_id.as_bytes()).unwrap();
    let package = member.key_package().unwrap();
    let request = encode(&package.key_package().tls_serialize_detached().unwrap());
    state.mls_member_snapshot = Some(encode(&member.encrypted_snapshot().unwrap()));
    save(guest.path(), &state).unwrap();
    let issue = || {
        let owner = tempfile::tempdir().unwrap();
        let (status, created) = create_enabled(owner.path(), &json!({"display_name":"Test"}));
        assert_eq!(status, 201);
        let (status, response) = add_member_enabled(
            owner.path(),
            &json!({"network_id":created["network_id"],"key_package":request}),
        );
        assert_eq!(status, 201);
        let mut invite = response["invite"].clone();
        invite["confirmed_owner_fingerprint_sha256"] = invite["owner_fingerprint_sha256"].clone();
        invite["mls_welcome"] = response["welcome"].clone();
        invite["mls_ratchet_tree"] = response["ratchet_tree"].clone();
        invite["mls_material_signature"] = response["mls_material_signature"].clone();
        invite
    };
    let first = issue();
    let other = issue();
    assert_eq!(join_enabled(guest.path(), &first).0, 201);
    assert_eq!(join_enabled(guest.path(), &first).0, 202);
    let (status, denied) = join_enabled(guest.path(), &other);
    assert_eq!(status, 403);
    assert_eq!(denied["error"], "network_mls_welcome_invalid");
    assert_eq!(load(guest.path()).networks.len(), 1);
}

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
        membership_routing: None,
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
    let mut owner_state = load(owner_home.path());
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

    // A queued broker redelivery may outlive the small direct receipt cache.
    let mut reloaded = load(recipient_home.path());
    reloaded.networks[0].mls_received_updates.clear();
    save(recipient_home.path(), &reloaded).unwrap();
    let (status, older_retry) = apply_membership_update(recipient_home.path(), &payload);
    assert_eq!(status, 202, "{older_retry}");
    assert_eq!(older_retry["mls_epoch"], first["mls_epoch"]);
    assert_eq!(older_retry["deduplicated"], true);

    let mut altered = payload;
    altered["mls_commit_signature"] = json!(encode(&[0; 64]));
    assert_eq!(
        apply_membership_update(recipient_home.path(), &altered).0,
        403
    );

    let final_member = LocalMlsMember::new(b"test-fourth-member").unwrap();
    let package = final_member.key_package().unwrap();
    let (commit, _) = owner.add_member_with_commit(package.key_package()).unwrap();
    owner_state.networks[0].membership_routing = Some(serde_json::from_value(json!({
        "runtime_id":"d39f63fe-9381-48e8-baea-df4f38b432a2",
        "recipients":[
            {"recipient_key_id":recipient_state.device_key_id,"recipient_uaid":"uaid:aid:recipient"},
            {"recipient_key_id":"former-member","recipient_uaid":"uaid:aid:former-member"}
        ]
    })).unwrap());
    assert!(queue_configured_membership(
        &mut owner_state,
        network_id,
        &owner,
        "AQIDBA",
        &signer,
        None
    )
    .is_err());
    assert!(owner_state.membership_outbox.is_empty());
    queue_configured_membership(
        &mut owner_state,
        network_id,
        &owner,
        &encode(&commit),
        &signer,
        None,
    )
    .unwrap();
    owner_state.networks[0].mls_snapshot = Some(encode(&owner.snapshot().unwrap()));
    save(owner_home.path(), &owner_state).unwrap();
    let persisted = load(owner_home.path());
    assert_eq!(persisted.membership_outbox.len(), 1);
    let entry = serde_json::to_value(&persisted.membership_outbox[0]).unwrap();
    let envelope: AgentNetworkCiphertextEnvelopeV1 =
        serde_json::from_value(entry["envelope"].clone()).unwrap();
    assert_eq!(envelope.recipient_key_id, recipient_state.device_key_id);
    let mut wrong_epoch = envelope.clone();
    wrong_epoch.epoch += 1;
    wrong_epoch.signature = encode(signer.sign(&envelope_signing_bytes(&wrong_epoch)).as_ref());
    assert_eq!(
        apply_relay_membership_enabled(recipient_home.path(), &wrong_epoch).0,
        400
    );
    let mut wrong_recipient = envelope.clone();
    wrong_recipient.recipient_key_id = "unintended-endpoint".to_owned();
    assert_eq!(
        apply_relay_membership_enabled(recipient_home.path(), &wrong_recipient).0,
        403
    );

    // The recipient is still one epoch behind when its owner removes it.
    let (status, removed) = remove_member_enabled(
        owner_home.path(),
        &json!({
            "network_id":network_id,"request_id":"remove-lagging","member_index":1,
            "epoch":owner.current_epoch()
        }),
    );
    assert_eq!(status, 201, "{removed}");
    assert_eq!(removed["relay_queued"], true);
    let pending = &load(owner_home.path()).membership_outbox;
    assert_eq!(pending.len(), 2);
    let update = |index: usize| -> AgentNetworkCiphertextEnvelopeV1 {
        serde_json::from_value(serde_json::to_value(&pending[index]).unwrap()["envelope"].clone())
            .unwrap()
    };
    let envelope = update(0);
    let removal = update(1);
    use super::super::core::{invite_public_key, join_enabled, make_invite};
    let signed_invite = |state: &State| {
        let key = invite_public_key(&state.device_secret).unwrap();
        let (_, mut invite) = make_invite(&state.device_secret, network_id, "Test", &key);
        invite["confirmed_owner_fingerprint_sha256"] = invite["owner_fingerprint_sha256"].clone();
        invite
    };
    let retry_join = |invite: &Value| join_enabled(recipient_home.path(), invite).0;
    let original = signed_invite(&owner_state);
    assert_eq!(retry_join(&signed_invite(&recipient_state)), 403);
    assert_eq!(retry_join(&original), 202);
    assert_eq!(removal.epoch, envelope.epoch + 1);
    assert_eq!(
        apply_relay_membership_enabled(recipient_home.path(), &removal).0,
        409
    );
    let (status, relay_receipt) = apply_relay_membership_enabled(recipient_home.path(), &envelope);
    assert_eq!(status, 202, "{relay_receipt}");
    assert_eq!(relay_receipt["mls_epoch"], owner.current_epoch());
    let (status, replay) = apply_relay_membership_enabled(recipient_home.path(), &envelope);
    assert_eq!(status, 202, "{replay}");
    assert_eq!(replay["deduplicated"], true);
    let (status, applied) = apply_relay_membership_enabled(recipient_home.path(), &removal);
    assert_eq!(status, 202, "{applied}");
    assert_eq!(applied["mls_epoch"], removed["mls_epoch"]);
    assert_eq!(retry_join(&original), 409);
}
