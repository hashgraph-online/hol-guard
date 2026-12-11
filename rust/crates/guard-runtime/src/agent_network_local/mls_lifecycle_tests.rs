use super::*;
use crate::agent_network_local::context::{
    apply_relay_context_enabled, context_envelope_signing_bytes, quarantine_context,
};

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
    assert!(
        queue_configured_membership(&mut owner_state, network_id, &owner, "AQIDBA", &signer)
            .is_err()
    );
    assert!(owner_state.membership_outbox.is_empty());
    queue_configured_membership(
        &mut owner_state,
        network_id,
        &owner,
        &encode(&commit),
        &signer,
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

    let (status, relay_receipt) = apply_relay_membership_enabled(recipient_home.path(), &envelope);
    assert_eq!(status, 202, "{relay_receipt}");
    assert_eq!(relay_receipt["mls_epoch"], owner.current_epoch());
    let (status, replay) = apply_relay_membership_enabled(recipient_home.path(), &envelope);
    assert_eq!(status, 202, "{replay}");
    assert_eq!(replay["deduplicated"], true);
}

#[test]
fn network_context_quarantine_requires_the_authenticated_mls_sender() {
    let owner_home = tempfile::tempdir().unwrap();
    let recipient_home = tempfile::tempdir().unwrap();
    let (status, created) =
        super::super::core::create_enabled(owner_home.path(), &json!({"display_name":"Test"}));
    assert_eq!(status, 201);
    let network_id = created["network_id"].as_str().unwrap();
    let owner_state = load(owner_home.path());
    let mut owner = restore_group(&owner_state, network_id).unwrap();

    let other = LocalMlsMember::new(b"other-member").unwrap();
    let other_package = other.key_package().unwrap();
    owner.add_member(other_package.key_package()).unwrap();
    let mut recipient_state = super::super::core::fresh();
    let recipient = LocalMlsMember::new(recipient_state.device_key_id.as_bytes()).unwrap();
    let recipient_package = recipient.key_package().unwrap();
    let welcome = owner.add_member(recipient_package.key_package()).unwrap();
    let recipient_group = join_group_from_serialized(
        recipient,
        &welcome,
        network_id.as_bytes(),
        &owner.serialized_ratchet_tree().unwrap(),
    )
    .unwrap();
    let mut network = owner_state.networks[0].clone();
    network.mls_snapshot = Some(encode(&recipient_group.snapshot().unwrap()));
    recipient_state.networks.push(network);
    save(recipient_home.path(), &recipient_state).unwrap();

    let package = json!({
        "schema_version":guard_contracts::AGENT_NETWORK_CONTEXT_PACKAGE_SCHEMA_V1,
        "package_id":"context-example",
        "source_digest":"a".repeat(64),
        "revision":1,
        "disclosure_class":"summary",
        "expires_at":"2099-01-01T00:00:00Z",
        "ciphertext":"opaque-content",
        "provenance_signature":"opaque-signature",
    });
    let wrong_target = json!({"recipient_key_id":"other-member","package":package});
    let wrong_ciphertext = owner
        .encrypt(&serde_json::to_vec(&wrong_target).unwrap())
        .unwrap();
    let wrong_request = json!({"network_id":network_id,"mls_ciphertext":encode(&wrong_ciphertext),
        "sender_key_id":owner_state.device_key_id});
    let (status, receipt) = quarantine_context(recipient_home.path(), &wrong_request);
    assert_eq!(status, 403);
    assert_eq!(receipt["error"], "network_mls_context_recipient_mismatch");
    assert!(load(recipient_home.path()).context_proposals.is_empty());

    let delivery = json!({"recipient_key_id":recipient_state.device_key_id,"package":package});
    let ciphertext = owner
        .encrypt(&serde_json::to_vec(&delivery).unwrap())
        .unwrap();
    let mut request = json!({"network_id":network_id,"mls_ciphertext":encode(&ciphertext),
        "sender_key_id":"other-member"});
    let (status, receipt) = quarantine_context(recipient_home.path(), &request);
    assert_eq!(status, 403);
    assert_eq!(receipt["error"], "network_mls_context_unverified");
    assert!(load(recipient_home.path()).context_proposals.is_empty());

    request["sender_key_id"] = json!(owner_state.device_key_id);
    let (status, first) = quarantine_context(recipient_home.path(), &request);
    assert_eq!(status, 202, "{first}");
    assert_eq!(first["state"], "quarantined");
    assert_eq!(first["deduplicated"], false);
    assert_eq!(first["package_id"], "context-example");
    assert_eq!(first.as_object().unwrap().len(), 3);

    let persisted = load(recipient_home.path());
    let source = persisted.context_proposals[0]
        .verified_source
        .as_ref()
        .unwrap();
    assert_eq!(source.network_id, network_id);
    assert_eq!(source.sender_key_id, owner_state.device_key_id);
    let (status, retry) = quarantine_context(recipient_home.path(), &request);
    assert_eq!(status, 202);
    assert_eq!(retry["package_id"], first["package_id"]);
    assert_eq!(retry["deduplicated"], true);
    assert_eq!(load(recipient_home.path()).context_proposals.len(), 1);

    let mut relayed = delivery;
    relayed["package"]["package_id"] = json!("relayed-context");
    let ciphertext = owner
        .encrypt(&serde_json::to_vec(&relayed).unwrap())
        .unwrap();
    let message_id = "3a522042-6f5e-4983-9c0f-c6d1bfcc784d";
    let now = chrono::Utc::now();
    let timestamp = |time: chrono::DateTime<chrono::Utc>| {
        time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    };
    let mut envelope = AgentNetworkCiphertextEnvelopeV1 {
        schema_version: guard_contracts::AGENT_NETWORK_ENVELOPE_SCHEMA_V1.into(),
        protocol_version: guard_contracts::AGENT_NETWORK_PROTOCOL_VERSION_V1.into(),
        network_id: network_id.into(),
        conversation_id: Some(
            guard_command::agent_network_transport::CONTEXT_CONVERSATION_ID.into(),
        ),
        message_id: message_id.into(),
        sender_key_id: owner_state.device_key_id.clone(),
        recipient_key_id: recipient_state.device_key_id.clone(),
        epoch: owner.current_epoch(),
        nonce: encode(&[0; 12]),
        ciphertext: encode(&ciphertext),
        aad_sha256: "0".repeat(64),
        idempotency_key: message_id.into(),
        created_at: timestamp(now),
        expires_at: timestamp(now + chrono::Duration::hours(1)),
        signature: String::new(),
    };
    envelope.signature =
        encode(&owner.sign_test_message(&context_envelope_signing_bytes(&envelope)));
    let mut altered = envelope.clone();
    altered.message_id = "00e8fbc1-2f5c-4437-b27d-e7b03309cc3d".into();
    let (status, blocked) = apply_relay_context_enabled(recipient_home.path(), &altered);
    assert_eq!(status, 403);
    assert_eq!(
        blocked["error"],
        "network_context_envelope_signature_invalid"
    );

    let (status, relayed_receipt) = apply_relay_context_enabled(recipient_home.path(), &envelope);
    assert_eq!(status, 202, "{relayed_receipt}");
    assert_eq!(relayed_receipt["message_id"], message_id);
    assert_eq!(relayed_receipt["package_id"], "relayed-context");
    assert_eq!(relayed_receipt["deduplicated"], false);
    assert_eq!(
        apply_relay_context_enabled(recipient_home.path(), &altered).0,
        403
    );

    let mut expired = load(recipient_home.path());
    expired.context_proposals[0].package.expires_at = "2000-01-01T00:00:00Z".into();
    save(recipient_home.path(), &expired).unwrap();
    assert_eq!(
        quarantine_context(recipient_home.path(), &request),
        (202, retry.clone())
    );

    let mut incoming = delivery;
    incoming["package"]["package_id"] = json!("current-context");
    let mut new_request = request.clone();
    new_request["mls_ciphertext"] = json!(encode(
        &owner
            .encrypt(&serde_json::to_vec(&incoming).unwrap())
            .unwrap()
    ));
    assert_eq!(
        quarantine_context(recipient_home.path(), &new_request).0,
        202
    );
    let pruned = load(recipient_home.path());
    assert_eq!(pruned.context_proposals.len(), 1);
    assert_eq!(pruned.context_receipts[0].package_id, "context-example");
    assert_eq!(
        quarantine_context(recipient_home.path(), &request),
        (202, retry.clone())
    );

    incoming["package"]["package_id"] = json!("expired-in-transit");
    incoming["package"]["expires_at"] = json!("2000-01-01T00:00:00Z");
    new_request["mls_ciphertext"] = json!(encode(
        &owner
            .encrypt(&serde_json::to_vec(&incoming).unwrap())
            .unwrap()
    ));
    let (status, discarded) = quarantine_context(recipient_home.path(), &new_request);
    assert_eq!(status, 202);
    assert_eq!(
        discarded,
        json!({"package_id":"expired-in-transit","state":"expired","deduplicated":false})
    );
    let (status, expired_retry) = quarantine_context(recipient_home.path(), &new_request);
    assert_eq!(status, 202);
    assert_eq!(expired_retry["deduplicated"], true);
    let mut expired = load(recipient_home.path());
    assert_eq!(expired.context_proposals.len(), 1);
    assert_ne!(
        expired.networks[0].mls_snapshot,
        pruned.networks[0].mls_snapshot
    );

    expired.networks.clear();
    save(recipient_home.path(), &expired).unwrap();
    assert_eq!(
        quarantine_context(recipient_home.path(), &request),
        (202, retry)
    );
    request["sender_key_id"] = json!("other-member");
    assert_ne!(quarantine_context(recipient_home.path(), &request).0, 202);
    let (status, relayed_retry) = apply_relay_context_enabled(recipient_home.path(), &envelope);
    assert_eq!(status, 202);
    assert_eq!(relayed_retry["package_id"], "relayed-context");
    assert_eq!(relayed_retry["deduplicated"], true);
    assert_ne!(
        apply_relay_context_enabled(recipient_home.path(), &altered).0,
        202
    );
}
