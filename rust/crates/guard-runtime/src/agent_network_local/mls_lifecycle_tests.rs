use super::*;
use crate::agent_network_local::context::{apply_relay_context_enabled, quarantine_context};
use crate::agent_network_local::context_workspace::{
    admit_verified_context_enabled, preview_verified_context, reviewed_sources,
};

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
    let example_digest = &source.ciphertext_digest;
    assert_eq!(source.network_id, network_id);
    assert_eq!(source.sender_key_id, owner_state.device_key_id);
    let (status, retry) = quarantine_context(recipient_home.path(), &request);
    assert_eq!(status, 202);
    assert_eq!(retry["package_id"], first["package_id"]);
    assert_eq!(retry["state"], "quarantined");
    assert_eq!(retry["deduplicated"], true);
    assert_eq!(load(recipient_home.path()).context_proposals.len(), 1);

    let mut relayed = delivery.clone();
    relayed["package"]["package_id"] = json!("relayed-context");
    let mut sending = load(owner_home.path());
    sending.networks[0].mls_snapshot = Some(encode(&owner.snapshot().unwrap()));
    let epoch = owner.current_epoch();
    reset_send_window(&mut sending, network_id, epoch);
    save(owner_home.path(), &sending).unwrap();
    let mut too_large = relayed.clone();
    too_large["package"]["ciphertext"] = json!("A".repeat(64 * 1024));
    let (status, blocked) = encrypt_enabled(
        owner_home.path(),
        &json!({"network_id":network_id,"context":too_large}),
    );
    assert_eq!(status, 400);
    assert_eq!(
        blocked["max_context_bytes"],
        guard_contracts::AGENT_NETWORK_MAX_RELAY_CONTEXT_BYTES
    );
    assert_eq!(
        load(owner_home.path()).mls_send_windows[network_id].prepared,
        0
    );

    sending
        .mls_send_windows
        .get_mut(network_id)
        .unwrap()
        .prepared = APPLICATION_SENDS_PER_EPOCH;
    save(owner_home.path(), &sending).unwrap();
    let (status, limit) = encrypt_enabled(
        owner_home.path(),
        &json!({"network_id":network_id,"context":relayed}),
    );
    assert_eq!(status, 409);
    assert_eq!(limit["error"], "network_mls_epoch_update_required");
    assert_eq!(limit["mls_epoch"], epoch);
    let rekey_request = json!({"network_id":network_id,"mls_epoch":epoch});
    assert_eq!(
        rotate_application_epoch_enabled(recipient_home.path(), &rekey_request).0,
        403
    );
    let (status, update) = rotate_application_epoch_enabled(owner_home.path(), &rekey_request);
    assert_eq!(status, 201, "{update}");
    assert_eq!(update["mls_epoch"], epoch + 1);
    assert_eq!(update["relay_queued"], false);
    assert_eq!(
        load(owner_home.path()).mls_send_windows[network_id].prepared,
        0
    );
    assert_eq!(
        rotate_application_epoch_enabled(owner_home.path(), &rekey_request).0,
        409
    );
    let (status, updated) = apply_membership_update(recipient_home.path(), &update);
    assert_eq!(status, 202, "{updated}");
    assert_eq!(updated["mls_epoch"], epoch + 1);
    let mut wrong_target = relayed.clone();
    wrong_target["recipient_key_id"] = json!("absent-peer");
    assert_eq!(
        encrypt_enabled(
            owner_home.path(),
            &json!({"network_id":network_id,"context":wrong_target})
        )
        .0,
        403
    );
    let (status, prepared) = encrypt_enabled(
        owner_home.path(),
        &json!({"network_id":network_id,"context":relayed}),
    );
    assert_eq!(status, 200, "{prepared}");
    assert_eq!(prepared["plaintext"], false);
    assert!(!prepared.to_string().contains("opaque-content"));
    let envelope: AgentNetworkCiphertextEnvelopeV1 =
        serde_json::from_value(prepared["envelope"].clone()).unwrap();
    let message_id = &envelope.message_id;
    let mut altered = envelope.clone();
    altered.message_id = "00e8fbc1-2f5c-4437-b27d-e7b03309cc3d".into();
    let (status, blocked) = apply_relay_context_enabled(recipient_home.path(), &altered, None);
    assert_eq!(status, 403);
    assert_eq!(
        blocked["error"],
        "network_context_envelope_signature_invalid"
    );

    let (status, relayed_receipt) =
        apply_relay_context_enabled(recipient_home.path(), &envelope, None);
    assert_eq!(status, 202, "{relayed_receipt}");
    assert_eq!(relayed_receipt["message_id"], message_id.as_str());
    assert_eq!(relayed_receipt["package_id"], "relayed-context");
    assert_eq!(relayed_receipt["deduplicated"], false);
    assert_eq!(
        apply_relay_context_enabled(recipient_home.path(), &altered, None).0,
        403
    );

    let (status, prepared) = encrypt_enabled(
        owner_home.path(),
        &json!({
            "network_id": network_id,
            "context_documents": {
                "recipient_key_id": recipient_state.device_key_id,
                "package_id": "sealed-context",
                "disclosure_class": "summary",
                "expires_at": "2099-01-01T00:00:00Z",
                "documents": [{"id":"reviewed-source","text":"Private source example","start_line":1}],
            },
        }),
    );
    assert_eq!(status, 200, "{prepared}");
    assert!(!prepared.to_string().contains("Private source example"));
    let sealed: AgentNetworkCiphertextEnvelopeV1 =
        serde_json::from_value(prepared["envelope"].clone()).unwrap();
    let receiving_runtime = "368d96d2-ae26-44f9-a97d-18948313609d";
    let (status, receipt) =
        apply_relay_context_enabled(recipient_home.path(), &sealed, Some(receiving_runtime));
    assert_eq!(status, 202, "{receipt}");
    let received = load(recipient_home.path());
    let proof = receipt["peer_signature"].as_str().unwrap();
    let sender = load(owner_home.path());
    use super::super::context::verifies_delivery;
    assert!(verifies_delivery(&sender, &sealed, proof));
    assert!(!verifies_delivery(&sender, &sealed, &sealed.signature));
    assert!(!verifies_delivery(&received, &sealed, proof));
    let mut wrong = sealed.clone();
    wrong.message_id = envelope.message_id.clone();
    assert!(!verifies_delivery(&sender, &wrong, proof));
    wrong = sealed.clone();
    wrong.epoch += 1;
    assert!(!verifies_delivery(&sender, &wrong, proof));
    wrong = sealed.clone();
    wrong.recipient_key_id = "other-member".into();
    assert!(!verifies_delivery(&sender, &wrong, proof));
    wrong = sealed.clone();
    wrong.ciphertext.push('A');
    assert!(!verifies_delivery(&sender, &wrong, proof));
    let (_, retry) =
        apply_relay_context_enabled(recipient_home.path(), &sealed, Some(receiving_runtime));
    assert_eq!(retry["peer_signature"], proof);
    assert_eq!(retry["deduplicated"], true);
    let proposal = received
        .context_proposals
        .iter()
        .find(|record| record.package.package_id == "sealed-context")
        .unwrap();
    assert!(proposal.content_key.is_some());
    let relay_receipt = proposal.relay_receipt.as_ref().unwrap();
    assert_eq!(relay_receipt.runtime_id, receiving_runtime);
    assert_eq!(relay_receipt.message_id, sealed.message_id);
    assert!(!relay_receipt.displayed);
    let metadata = super::super::context::proposal_metadata(proposal);
    assert!(metadata.get("content_key").is_none());
    assert!(metadata.get("relay_receipt").is_none());
    assert!(metadata["package"].get("ciphertext").is_none());
    assert!(!metadata.to_string().contains("Private source example"));
    let (status, preview) = preview_verified_context(&received, "sealed-context");
    assert_eq!(status, 200);
    assert_eq!(preview["documents"][0]["text"], "Private source example");
    let sealed_digest = preview["ciphertext_digest"].as_str().unwrap();
    assert_eq!(
        metadata["verified_source"]["ciphertext_digest"],
        sealed_digest
    );

    let mut failed = proposal.clone();
    let delivery_source = failed.verified_source.clone().unwrap();
    failed.package.expires_at = "2000-01-01T00:00:00Z".into();
    failed.cigar_scope_id = Some("reviewed-workspace".into());
    // The first request after a restart may be a retry, before any list refresh.
    let retry_home = tempfile::tempdir().unwrap();
    let mut retry_state = load(retry_home.path());
    retry_state.context_proposals.push(failed);
    save(retry_home.path(), &retry_state).unwrap();
    let (status, replay) =
        apply_relay_context_enabled(retry_home.path(), &sealed, Some(receiving_runtime));
    assert_eq!(status, 202);
    assert_eq!(replay["state"], "expired");
    assert_eq!(replay["deduplicated"], true);
    let expired_sealed = load(retry_home.path());
    assert!(!expired_sealed
        .context_proposals
        .iter()
        .any(|proposal| proposal.package.package_id == "sealed-context"));
    assert!(expired_sealed.context_receipts.iter().any(|receipt| {
        receipt.package_id == "sealed-context"
            && receipt.state == "expired"
            && receipt.source == delivery_source
    }));
    assert_eq!(
        preview_verified_context(&expired_sealed, "sealed-context").0,
        404
    );

    use guard_context_assistance::RuntimeError;
    let admission = admit_verified_context_enabled(
        recipient_home.path(),
        "sealed-context",
        sealed_digest,
        "reviewed-workspace",
        |admission| {
            assert!(admission.eligible);
            assert!(!admission
                .package
                .to_string()
                .contains("Private source example"));
            let (source, documents) = admission.documents.unwrap();
            assert_eq!(documents[0].text, "Private source example");
            assert!(documents[0].id.starts_with(&format!("{source}:")));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(admission["state"], "admitted");
    let admitted = load(recipient_home.path());
    let scoped = reviewed_sources(&admitted, "reviewed-workspace");
    assert_eq!(scoped.len(), 1);
    assert_eq!(scoped.values().next().unwrap().package_id, "sealed-context");
    assert!(reviewed_sources(&admitted, "different-workspace").is_empty());
    assert_eq!(
        admit_verified_context_enabled(
            recipient_home.path(),
            "sealed-context",
            sealed_digest,
            "reviewed-workspace",
            |admission| {
                assert!(admission.existing_source.is_some());
                assert!(admission.documents.is_none());
                Err(RuntimeError::ContextStale)
            },
        ),
        Err(RuntimeError::ContextStale)
    );
    assert!(load(recipient_home.path())
        .context_proposals
        .iter()
        .any(|proposal| {
            proposal.package.package_id == "sealed-context"
                && proposal.state == "admitted"
                && proposal.content_key.is_none()
        }));
    assert_eq!(
        preview_verified_context(&load(recipient_home.path()), "sealed-context").0,
        404,
    );
    let mut archived = admitted;
    archived
        .context_proposals
        .iter_mut()
        .find(|proposal| proposal.package.package_id == "sealed-context")
        .unwrap()
        .package
        .expires_at = "2000-01-01T00:00:00Z".into();
    super::super::context::retire_expired_context(&mut archived, chrono::Utc::now());
    let archive_home = tempfile::tempdir().unwrap();
    let mut archive = load(archive_home.path());
    archive.context_receipts = std::mem::take(&mut archived.context_receipts);
    save(archive_home.path(), &archive).unwrap();
    assert_eq!(
        admit_verified_context_enabled(
            archive_home.path(),
            "sealed-context",
            sealed_digest,
            "reviewed-workspace",
            |_| panic!("an archived receipt must not reopen evidence"),
        )
        .unwrap()["state"],
        "admitted"
    );
    assert_eq!(
        admit_verified_context_enabled(
            archive_home.path(),
            "sealed-context",
            sealed_digest,
            "different-workspace",
            |_| panic!("a different workspace must not receive archived evidence"),
        ),
        Err(RuntimeError::ScopeDenied)
    );
    owner = restore_group(&load(owner_home.path()), network_id).unwrap();

    let result = admit_verified_context_enabled(
        recipient_home.path(),
        "context-example",
        example_digest,
        "one-workspace",
        |admission| {
            assert!(admission.eligible);
            assert_eq!(admission.package["network_id"], network_id);
            assert_eq!(admission.package["ciphertext"], "opaque-content");
            assert!(admission.documents.is_none());
            Err(RuntimeError::StorageOutcomeUnknown)
        },
    );
    assert_eq!(result, Err(RuntimeError::StorageOutcomeUnknown));
    let result = admit_verified_context_enabled(
        recipient_home.path(),
        "context-example",
        example_digest,
        "another-workspace",
        |_| panic!("a retry must not reach another workspace"),
    );
    assert_eq!(result, Err(RuntimeError::ContextConflict));

    let mut expired = load(recipient_home.path());
    expired.context_proposals[0].package.expires_at = "2000-01-01T00:00:00Z".into();
    save(recipient_home.path(), &expired).unwrap();
    assert_eq!(
        admit_verified_context_enabled(
            recipient_home.path(),
            "context-example",
            example_digest,
            "one-workspace",
            |_| panic!("an expired retry must not reach CIGAR"),
        ),
        Err(RuntimeError::ContextStale),
    );
    let expired_context_retry =
        json!({"package_id":"context-example","state":"expired","deduplicated":true});
    assert_eq!(
        quarantine_context(recipient_home.path(), &request),
        (202, expired_context_retry.clone())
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
    assert_eq!(pruned.context_proposals.len(), 3);
    assert_eq!(
        quarantine_context(recipient_home.path(), &request),
        (202, expired_context_retry.clone())
    );

    incoming["package"]["package_id"] = json!("expired-in-transit");
    incoming["package"]["expires_at"] = json!("2000-01-01T00:00:00Z");
    let payload = owner
        .encrypt(&serde_json::to_vec(&incoming).unwrap())
        .unwrap();
    let expired_inner = super::super::context::prepare_context_envelope(
        network_id,
        &owner_state.device_key_id,
        recipient_state.device_key_id.clone(),
        &owner,
        &payload,
        None,
    )
    .unwrap();
    for replay in [false, true] {
        let (status, discarded) = apply_relay_context_enabled(
            recipient_home.path(),
            &expired_inner,
            Some(receiving_runtime),
        );
        assert_eq!(status, 202, "{discarded}");
        assert_eq!(discarded["state"], "expired");
        assert_eq!(discarded["deduplicated"], replay);
        assert!(discarded.get("peer_signature").is_none());
    }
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
    assert_eq!(expired.context_proposals.len(), 3);
    assert_ne!(
        expired.networks[0].mls_snapshot,
        pruned.networks[0].mls_snapshot
    );

    expired.networks.clear();
    assert!(reviewed_sources(&expired, "reviewed-workspace").is_empty());
    save(recipient_home.path(), &expired).unwrap();
    assert_eq!(
        quarantine_context(recipient_home.path(), &request),
        (202, expired_context_retry)
    );
    request["sender_key_id"] = json!("other-member");
    assert_ne!(quarantine_context(recipient_home.path(), &request).0, 202);
    let (status, relayed_retry) =
        apply_relay_context_enabled(recipient_home.path(), &envelope, None);
    assert_eq!(status, 202);
    assert_eq!(relayed_retry["package_id"], "relayed-context");
    assert_eq!(relayed_retry["deduplicated"], true);
    assert_ne!(
        apply_relay_context_enabled(recipient_home.path(), &altered, None).0,
        202
    );
}
