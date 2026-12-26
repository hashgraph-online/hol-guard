use super::*;

#[test]
fn quote_and_pair_require_opt_in_before_processing_credentials() {
    let home = tempfile::tempdir().unwrap();
    let expected = gate(home.path()).unwrap_err();
    assert_eq!(broker_quote(home.path(), &json!({})), expected);
    assert_eq!(broker_pair(home.path(), &json!({})), expected);
    assert_eq!(preview_invite(home.path(), &json!({})), expected);
    assert_eq!(broker_register(home.path(), &json!({})), expected);
    assert_eq!(
        broker_registration_status(home.path(), &json!({})),
        expected
    );
}

#[test]
fn paired_bearer_is_encrypted_and_omitted_from_the_daemon_reply() {
    let home = tempfile::tempdir().unwrap();
    let mut grant = PairedGrant {
        grant_id: "6a370b6e-842b-40fe-9b76-2f1fa66c4132".to_owned(),
        runtime_id: "68294d43-217b-4e5b-8fac-1ef6759653a8".to_owned(),
        token: format!("hol_agt_{}", "A".repeat(43)),
        scopes: vec!["network:relay".to_owned()],
        expires_at: (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339(),
        relay_uaid: None,
    };
    assert!(grant.validate());
    let mut store = EncryptedFileSecretStore::new(home.path());
    let reply = store_grant(&mut store, &grant).unwrap();
    assert_eq!(reply["state"], "paired");
    assert!(reply.get("token").is_none());
    let secret_id = format!("agent_network/broker_grant/{}", grant.runtime_id);
    let mut store = EncryptedFileSecretStore::new(home.path());
    let raw = std::fs::read(store.path_for(&secret_id)).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains(&grant.token));
    let restored = Zeroizing::new(store.get_secret(&secret_id).unwrap());
    let restored: PairedGrant = serde_json::from_str(&restored).unwrap();
    assert!(restored.token == grant.token);
    assert_eq!(restored.relay_uaid, None);
    grant.relay_uaid = Some("uaid:aid:linked-runtime".to_owned());
    assert!(grant.validate());
    assert_eq!(
        store_grant(&mut store, &grant).unwrap()["relay_uaid"],
        "uaid:aid:linked-runtime"
    );
    relay_worker::record_membership_runtime(home.path(), &grant.runtime_id).unwrap();
    assert_eq!(
        preferred_relay_address(home.path(), &core::load(home.path())),
        grant.relay_uaid
    );
    grant.relay_uaid = Some("uaid:".to_owned());
    assert!(!grant.validate());
    grant.relay_uaid = None;
    grant.scopes.push("message:send".to_owned());
    assert!(!grant.validate());
}

#[test]
fn confirmed_invite_routes_the_next_commit_to_existing_members_only() {
    use crate::agent_network_mls::LocalMlsMember;
    use openmls::prelude::tls_codec::Serialize as _;

    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let (status, created) = core::create_enabled(home, &json!({"display_name":"Test"}));
    assert_eq!(status, 201);
    let network_id = created["network_id"].as_str().unwrap();
    let invite = |identity: &str, address: &str| {
        let member = LocalMlsMember::new(identity.as_bytes()).unwrap();
        let package = member.key_package().unwrap();
        let wire = package.key_package().tls_serialize_detached().unwrap();
        json!({
            "network_id":network_id,
            "key_package":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(wire),
            "confirmed_relay_uaid":address
        })
    };
    let alice = invite("alice-device", "uaid:aid:alice");
    assert_eq!(mls_lifecycle::add_member_enabled(home, &alice).0, 409);
    assert!(core::load(home).networks[0].mls_add_updates.is_empty());

    let grant = PairedGrant {
        grant_id: "6a370b6e-842b-40fe-9b76-2f1fa66c4132".to_owned(),
        runtime_id: "68294d43-217b-4e5b-8fac-1ef6759653a8".to_owned(),
        token: format!("hol_agt_{}", "A".repeat(43)),
        scopes: vec!["network:relay".to_owned()],
        expires_at: (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339(),
        relay_uaid: Some("uaid:aid:owner".to_owned()),
    };
    store_grant(&mut EncryptedFileSecretStore::new(home), &grant).unwrap();
    relay_worker::record_membership_runtime(home, &grant.runtime_id).unwrap();
    let (status, first) = mls_lifecycle::add_member_enabled(home, &alice);
    assert_eq!(status, 201, "{first}");
    assert_eq!(first["relay_enabled"], true);
    assert_eq!(
        mls_lifecycle::add_member_enabled(home, &alice),
        (201, first)
    );
    let mut duplicate_device = invite("alice-device", "uaid:aid:unused");
    duplicate_device
        .as_object_mut()
        .unwrap()
        .remove("confirmed_relay_uaid");
    assert_eq!(
        mls_lifecycle::add_member_enabled(home, &duplicate_device).1["error"],
        "network_mls_member_exists"
    );
    assert!(core::load(home).membership_outbox.is_empty());

    let bob = invite("bob-device", "uaid:aid:bob");
    let (status, second) = mls_lifecycle::add_member_enabled(home, &bob);
    assert_eq!(status, 201, "{second}");
    // A replacement route must not redirect a peer's queued update to the sender.
    let redirect = json!({
        "network_id":network_id,
        "recipients":[{"recipient_key_id":"alice-device","recipient_uaid":"uaid:aid:owner"}]
    });
    let refusal = membership_outbox::routing::configure_enabled(home, &redirect, &grant)
        .expect_err("sender address cannot stand in for a peer");
    assert_eq!(refusal.0, 400);
    assert_eq!(refusal.1["error"], "network_membership_route_invalid");
    let duplicated_address = invite("different-device", "uaid:aid:alice");
    assert_eq!(
        mls_lifecycle::add_member_enabled(home, &duplicated_address).0,
        409
    );
    let mut state = core::load(home);
    assert_eq!(state.networks[0].mls_add_updates.len(), 2);
    assert_eq!(state.membership_outbox.len(), 1);
    let queued = serde_json::to_value(&state.membership_outbox[0]).unwrap();
    assert_eq!(queued["recipient_uaid"], "uaid:aid:alice");
    assert_eq!(queued["envelope"]["recipient_key_id"], "alice-device");
    assert_eq!(queued["envelope"]["ciphertext"], second["commit"]);
    let envelope = serde_json::from_value(queued["envelope"].clone()).unwrap();
    let refused =
        membership_outbox::send_retained_ciphertext(home, &grant, "uaid:aid:owner", &envelope)
            .unwrap_err();
    assert_eq!(refused.1["error"], "network_membership_route_invalid");

    // A legacy self-route without a receipt must not interrupt the next peer.
    let acknowledged = || {
        let raw = json!({"messageId":envelope.message_id,"state":"acknowledged","ciphertext":true});
        membership_outbox::read_receipt(raw.to_string().as_bytes(), &envelope.message_id).unwrap()
    };
    let batch = [
        ("uaid:aid:owner", None),
        ("uaid:aid:alice", Some(acknowledged())),
        ("uaid:aid:owner", Some(acknowledged())),
    ];
    let results = batch
        .into_iter()
        .map(|(address, receipt)| {
            membership_outbox::membership_acknowledged(home, &grant, address, &envelope, receipt)
        })
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(results, [false, true, true]);

    state
        .membership_outbox
        .resize(512, state.membership_outbox[0].clone());
    core::save(home, &state).unwrap();
    let mut offline = invite("offline-device", "uaid:aid:unused");
    offline
        .as_object_mut()
        .unwrap()
        .remove("confirmed_relay_uaid");
    let (status, offline) = mls_lifecycle::add_member_enabled(home, &offline);
    assert_eq!(status, 201, "{offline}");
    assert_eq!(offline["relay_queued"], false);

    let remove = |member_index, request_id, epoch| {
        mls_lifecycle::remove_member_enabled(
            home,
            &json!({
                "network_id":network_id,"member_index":member_index,"request_id":request_id,"epoch":epoch,
            }),
        )
    };
    let (status, bob_removed) = remove(2, "remove-bob", &offline["mls_epoch"]);
    assert_eq!(status, 201, "{bob_removed}");
    assert_eq!(bob_removed["relay_queued"], false);
    let (status, retry) = remove(2, "remove-bob", &offline["mls_epoch"]);
    assert_eq!(status, 201, "{retry}");
    assert_eq!(retry["commit"], bob_removed["commit"]);
    assert_eq!(retry["relay_queued"], false);
    assert_eq!(
        mls_lifecycle::add_member_enabled(home, &bob).1["error"],
        "network_invite_no_longer_active"
    );
    // Drain the synthetic capacity fixture before exercising final delivery.
    let mut state = core::load(home);
    state.membership_outbox.clear();
    core::save(home, &state).unwrap();
    let (status, alice_removed) = remove(1, "remove-alice", &bob_removed["mls_epoch"]);
    assert_eq!(status, 201, "{alice_removed}");
    assert_eq!(alice_removed["relay_queued"], true);
    let configured = membership_outbox::routing::configure_enabled(
        home,
        &json!({"network_id":network_id, "recipients":[]}),
        &grant,
    )
    .unwrap();
    assert_eq!(configured["discarded_pending"], 0);
    let state = core::load(home);
    assert!(state.networks[0].membership_routing.is_none());
    assert_eq!(state.membership_outbox.len(), 1);
    let queued = serde_json::to_value(&state.membership_outbox[0]).unwrap();
    assert_eq!(queued["recipient_uaid"], "uaid:aid:alice");
    let envelope = &queued["envelope"];
    assert_eq!(envelope["recipient_key_id"], "alice-device");
    assert_eq!(envelope["ciphertext"], alice_removed["commit"]);
    let id = envelope["message_id"].as_str().unwrap();
    let delivery = membership_outbox::prepare_attempt(home, &grant, id)
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(delivery).unwrap()["envelope"],
        *envelope
    );
    let mut state = core::load(home);
    state.networks[0].mls_removal_receipts.clear();
    core::save(home, &state).unwrap();
    assert!(membership_outbox::prepare_attempt(home, &grant, id)
        .unwrap()
        .is_none());
    assert!(core::load(home).membership_outbox.is_empty());
}
