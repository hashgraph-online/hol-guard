use super::*;
use crate::agent_network_local::{
    core::invite_public_key_fingerprint,
    mls_lifecycle::{decode, encode},
};
use crate::agent_network_mls::LocalMlsMember;
use openmls::prelude::{tls_codec::Serialize as _, KeyPackage};

fn binding(package: &[u8], address: &str) -> [u8; 32] {
    Sha256::digest(json!(["guard-cluster-request/v1", encode(package), address]).to_string()).into()
}

pub(in crate::agent_network_local) fn queue_invite(
    state: &mut State,
    group: &LocalMlsGroup,
    package: &KeyPackage,
    signer: &Ed25519KeyPair,
    (peer, address): (&str, &str),
    response: &Value,
) -> Result<(), (u16, Value)> {
    let invalid = || failure(409, "network_invite_delivery_failed");
    let network_id = response["network_id"].as_str().ok_or_else(invalid)?;
    let (runtime, _) = state
        .networks
        .iter()
        .find(|n| n.network_id == network_id)
        .and_then(|n| n.membership_routing.as_ref())
        .and_then(|routing| routing.context_address(peer))
        .filter(|(_, uaid)| *uaid == address)
        .ok_or_else(invalid)?;
    let runtime = runtime.to_owned();
    let mut invite = response["invite"].clone();
    invite["mls_welcome"] = response["welcome"].clone();
    invite["mls_ratchet_tree"] = response["ratchet_tree"].clone();
    invite["mls_material_signature"] = response["mls_material_signature"].clone();
    let request = package.tls_serialize_detached().map_err(|_| invalid())?;
    let plaintext = Zeroizing::new(serde_json::to_vec(&invite).map_err(|_| invalid())?);
    let sealed = group
        .seal_invite(package, &binding(&request, address), &plaintext)
        .ok_or_else(invalid)?;
    let recipient = MembershipDestination {
        owner_questions: false,
        local_label: None,
        recipient_key_id: peer.into(),
        recipient_uaid: address.into(),
    };
    let delivery = RetainedCommit {
        network_id,
        epoch: 0,
        ciphertext: &encode(&sealed),
        signer,
        invite_deadline: Some(invite["expires_at"].as_str().ok_or_else(invalid)?),
    };
    append_delivery(state, &runtime, &recipient, &delivery)?;
    Ok(())
}

pub(in crate::agent_network_local::broker) fn preview_request(
    body: &Value,
) -> Result<(Vec<u8>, &str), (u16, Value)> {
    exact(body, &["key_package", "relay_uaid"])?;
    let request = decode(body.get("key_package"), 32 * 1024)
        .ok_or_else(|| failure(400, "network_mls_key_package_invalid"))?;
    let address = body["relay_uaid"]
        .as_str()
        .filter(|s| valid_recipient_uaid(s))
        .ok_or_else(|| failure(400, "network_membership_route_invalid"))?;
    Ok((request, address))
}

pub(in crate::agent_network_local::broker) fn preview(
    member: &LocalMlsMember,
    device: &str,
    request: &[u8],
    address: &str,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> Option<Value> {
    if envelope.epoch != 0
        || envelope.recipient_key_id != device
        || envelope.conversation_id.as_deref()
            != Some(agent_network_transport::MEMBERSHIP_CONVERSATION_ID)
        || envelope.validate().is_err()
        || !guard_contracts::envelope_lifetime_valid(envelope, std::time::SystemTime::now())
    {
        return None;
    }
    let sealed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&envelope.ciphertext)
        .ok()?;
    let plaintext = member.open_invite(request, &binding(request, address), &sealed)?;
    let invite: Value = serde_json::from_slice(&plaintext).ok()?;
    let owner = invite["owner_public_key"].as_str()?;
    if invite.as_object()?.len() != 10 + usize::from(invite.get("reply_route").is_some())
        || invite["network_id"] != envelope.network_id
        || invite["expires_at"] != envelope.expires_at
        || invite["owner_fingerprint_sha256"] != invite_public_key_fingerprint(owner)
    {
        return None;
    }
    let key = decode(invite.get("owner_public_key"), 64)?;
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&envelope.signature)
        .ok()?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&envelope_signing_bytes(envelope), &signature)
        .ok()?;
    Some(invite)
}

#[test]
fn encrypted_invitation_survives_restart_and_requires_confirmed_join() {
    use crate::agent_network_local::{core, mls_lifecycle};
    let owner = tempfile::tempdir().unwrap();
    let home = owner.path();
    let guest = tempfile::tempdir().unwrap();
    let mut state = core::fresh();
    let member = LocalMlsMember::new(state.device_key_id.as_bytes()).unwrap();
    let request = member
        .key_package()
        .unwrap()
        .key_package()
        .tls_serialize_detached()
        .unwrap();
    state.mls_member_snapshot = Some(encode(&member.encrypted_snapshot().unwrap()));
    save(guest.path(), &state).unwrap();
    let (status, created) = core::create_enabled(home, &json!({"display_name":"Secret name"}));
    assert_eq!(status, 201);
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
    let address = "uaid:aid:guest";
    let mut body = json!({"network_id":created["network_id"],"key_package":encode(&request),"deliver_invite":true});
    assert_eq!(mls_lifecycle::add_member_enabled(home, &body).0, 400);
    body["confirmed_relay_uaid"] = json!(address);
    let (status, reply) = mls_lifecycle::add_member_enabled(home, &body);
    assert_eq!(status, 201, "{}", reply["error"]);
    assert_eq!(reply["invite_queued"], true);
    assert_eq!(
        mls_lifecycle::add_member_enabled(home, &body),
        (201, reply.clone())
    );
    let mut owner_state = load(home);
    assert_eq!(owner_state.membership_outbox.len(), 1);
    let envelope = &mut owner_state.membership_outbox[0].envelope;
    assert!(!serde_json::to_string(envelope)
        .unwrap()
        .contains("Secret name"));
    assert_eq!(envelope.expires_at, reply["invite"]["expires_at"]);
    let state = load(guest.path());
    let preview = |state: &State,
                   request: &[u8],
                   address: &str,
                   envelope: &AgentNetworkCiphertextEnvelopeV1| {
        preview(
            &mls_lifecycle::pending_member(state).unwrap(),
            &state.device_key_id,
            request,
            address,
            envelope,
        )
    };
    assert!(preview(&state, &request, "uaid:aid:other", envelope).is_none());
    let mut forged = envelope.clone();
    forged.signature = reply["invite"]["signature"].as_str().unwrap().into();
    assert!(preview(&state, &request, address, &forged).is_none());
    let mut invite = preview(&state, &request, address, envelope).unwrap();
    assert_eq!(invite["display_name"], "Secret name");
    assert!(load(guest.path()).networks.is_empty());
    invite["confirmed_owner_fingerprint_sha256"] = invite["owner_fingerprint_sha256"].clone();
    let mut guest_grant =
        read_grant(&mut EncryptedFileSecretStore::new(home), &grant.runtime_id).unwrap();
    let mut store = EncryptedFileSecretStore::new(guest.path());
    guest_grant.relay_uaid = Some(address.into());
    guest_grant.runtime_id = "368d96d2-ae26-44f9-a97d-18948313609d".into();
    store_grant(&mut store, &guest_grant).unwrap();
    relay_worker::record_membership_runtime(guest.path(), &guest_grant.runtime_id).unwrap();
    store_grant(&mut store, &grant).unwrap();
    relay_worker::record_membership_runtime(guest.path(), &grant.runtime_id).unwrap();
    let (code, error) = core::join_enabled(guest.path(), &invite);
    assert_eq!(code, 409);
    assert_eq!(error["error"], "network_reply_profile_mismatch");
    relay_worker::record_membership_runtime(guest.path(), &guest_grant.runtime_id).unwrap();
    for field in ["device", "owner", "recipient", "signature"] {
        let mut altered = invite.clone();
        altered["reply_route"][field] = json!("uaid:aid:other");
        assert_eq!(core::join_enabled(guest.path(), &altered).0, 403);
    }
    assert!(load(guest.path()).networks.is_empty());
    assert_eq!(core::join_enabled(guest.path(), &invite).0, 201);
    let joined = load(guest.path());
    let routes = joined.networks[0].membership_routing.as_ref().unwrap();
    assert_eq!(
        routes.context_address(&owner_state.device_key_id),
        Some((guest_grant.runtime_id.as_str(), "uaid:aid:owner"))
    );
    assert!(preview(&load(guest.path()), &request, address, envelope).is_none());
    envelope.expires_at = "2000-01-01T00:00:00Z".into();
    let id = envelope.message_id.clone();
    save(home, &owner_state).unwrap();
    assert!(prepare_attempt(home, &grant, &id).unwrap().is_none());
    assert!(load(home).membership_outbox.is_empty());
}
