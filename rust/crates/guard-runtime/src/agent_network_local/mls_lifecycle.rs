use super::broker::membership_outbox::{
    attach_invited_peer, queue_configured_membership, valid_recipient_uaid,
};
use super::broker::preferred_relay_address;
use super::core::{gate, invite_key_pair, load, make_invite, save};
use super::delivery::{bounded_ascii, envelope_signing_bytes};
use super::*;
use crate::agent_network_mls::{
    decrypt, join_group_from_serialized, private_commit_epoch, LocalMlsGroup, LocalMlsMember,
};
use base64::Engine;
use openmls::prelude::tls_codec::Serialize as TlsSerialize;
use openmls::prelude::CredentialType;

const MEMBERSHIP_UPDATE_LIMIT: usize = 32;

pub(super) fn decode(value: Option<&Value>, max: usize) -> Option<Vec<u8>> {
    let value = bounded_ascii(value, max)?;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .ok()
}

pub(super) fn encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub(super) fn owner_signer(
    state: &State,
    network: &Network,
) -> Result<Ed25519KeyPair, (u16, Value)> {
    invite_key_pair(&state.device_secret)
        .filter(|key| {
            network.owner_public_key.as_deref() == Some(&encode(key.public_key().as_ref()))
        })
        .ok_or_else(|| (403, json!({"error":"network_owner_required"})))
}

fn owner_mls_signing_bytes(network_id: &str, artifacts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = b"hol-agent-network-owner-mls/v1\0".to_vec();
    bytes.extend(Sha256::digest(network_id.as_bytes()));
    bytes.push(artifacts.len() as u8);
    for artifact in artifacts {
        bytes.extend(Sha256::digest(artifact));
    }
    bytes
}

fn sign_owner_mls(signer: &Ed25519KeyPair, network_id: &str, artifacts: &[&[u8]]) -> String {
    encode(
        signer
            .sign(&owner_mls_signing_bytes(network_id, artifacts))
            .as_ref(),
    )
}

fn signed_update(
    signer: &Ed25519KeyPair,
    network_id: &str,
    mls_epoch: u64,
    commit: &[u8],
) -> MlsMembershipUpdate {
    MlsMembershipUpdate {
        network_id: network_id.to_owned(),
        mls_epoch,
        commit: encode(commit),
        mls_commit_signature: sign_owner_mls(signer, network_id, &[commit]),
    }
}

fn owner_mls_signature_valid(network: &Network, artifacts: &[&[u8]], signature: &[u8]) -> bool {
    let Some(public_key) = network.owner_public_key.as_deref().and_then(|key| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(key)
            .ok()
    }) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(
            &owner_mls_signing_bytes(&network.network_id, artifacts),
            signature,
        )
        .is_ok()
}

pub(super) fn network_mut<'a>(state: &'a mut State, network_id: &str) -> Option<&'a mut Network> {
    state
        .networks
        .iter_mut()
        .find(|network| network.network_id == network_id)
}

pub(super) fn restore_group(
    state: &State,
    network_id: &str,
) -> Result<LocalMlsGroup, (u16, Value)> {
    let network = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| (404, json!({"error":"network_not_found"})))?;
    let snapshot = network
        .mls_snapshot
        .as_deref()
        .and_then(|value| decode(Some(&json!(value)), 8 * 1024 * 1024))
        .ok_or_else(|| (409, json!({"error":"network_mls_state_missing"})))?;
    LocalMlsGroup::restore_snapshot(state.device_key_id.as_bytes(), &snapshot)
        .map_err(|_| (409, json!({"error":"network_mls_state_invalid"})))
}

pub(crate) fn key_package(home: &Path) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let member = match state.mls_member_snapshot.as_deref() {
        Some(snapshot) => {
            let Some(bytes) = decode(Some(&json!(snapshot)), 8 * 1024 * 1024) else {
                return (409, json!({"error":"network_mls_identity_invalid"}));
            };
            match LocalMlsMember::from_encrypted_snapshot(state.device_key_id.as_bytes(), &bytes) {
                Ok(member) => member,
                Err(_) => return (409, json!({"error":"network_mls_identity_invalid"})),
            }
        }
        None => match LocalMlsMember::new(state.device_key_id.as_bytes()) {
            Ok(member) => member,
            Err(_) => return (500, json!({"error":"network_mls_identity_failed"})),
        },
    };
    let Ok(bundle) = member.key_package() else {
        return (500, json!({"error":"network_mls_key_package_failed"}));
    };
    let Ok(snapshot) = member.encrypted_snapshot() else {
        return (500, json!({"error":"network_mls_identity_failed"}));
    };
    state.mls_member_snapshot = Some(encode(&snapshot));
    if save(home, &state).is_err() {
        return (500, json!({"error":"network_state_write_failed"}));
    }
    let Ok(serialized) = bundle.key_package().tls_serialize_detached() else {
        return (500, json!({"error":"network_mls_key_package_failed"}));
    };
    let mut response =
        json!({"key_package":encode(&serialized),"device_key_id":state.device_key_id});
    if let Some(address) = preferred_relay_address(home, &state) {
        response["relay_uaid"] = json!(address);
    }
    (200, response)
}

pub(crate) fn add_member(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    add_member_enabled(home, body)
}

pub(super) fn add_member_enabled(home: &Path, body: &Value) -> (u16, Value) {
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(network_id) = bounded_ascii(body.get("network_id"), 128) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(key_package_bytes) = decode(body.get("key_package"), 32 * 1024) else {
        return (400, json!({"error":"network_mls_key_package_invalid"}));
    };
    let mut state = load(home);
    let Some(network) = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
    else {
        return (404, json!({"error":"network_not_found"}));
    };
    let signer = match owner_signer(&state, network) {
        Ok(signer) => signer,
        Err(answer) => return answer,
    };
    let mut group = match restore_group(&state, &network_id) {
        Ok(group) => group,
        Err(answer) => return answer,
    };
    let relay_address = if let Some(address) = body.get("confirmed_relay_uaid") {
        let Some(uaid) = address.as_str().filter(|uaid| valid_recipient_uaid(uaid)) else {
            return (400, json!({"error":"network_membership_route_invalid"}));
        };
        Some(uaid)
    } else {
        None
    };
    let request_digest = hex::encode(Sha256::digest(
        json!([
            network_id,
            hex::encode(Sha256::digest(&key_package_bytes)),
            relay_address
        ])
        .to_string(),
    ));
    state.mls_invite_receipts.retain(|receipt| {
        chrono::DateTime::parse_from_rfc3339(&receipt.expires_at)
            .is_ok_and(|expires| expires.with_timezone(&chrono::Utc) > chrono::Utc::now())
    });
    if let Some(receipt) = state
        .mls_invite_receipts
        .iter()
        .find(|receipt| receipt.request_digest == request_digest)
    {
        // This exact package was validated before the first add. A retry can
        // recover its unexpired Welcome after the package lifetime ends.
        if let Some(response) = receipt.response.as_ref().filter(|_| {
            receipt.network_id == network_id && group.contains_peer(&receipt.recipient_key_id)
        }) {
            return (201, response.clone());
        }
        return (409, json!({"error":"network_invite_no_longer_active"}));
    }
    let key_package = match group.validate_key_package(&key_package_bytes) {
        Ok(key_package) => key_package,
        Err(_) => return (400, json!({"error":"network_mls_key_package_invalid"})),
    };
    let credential = key_package.leaf_node().credential();
    if credential.credential_type() != CredentialType::Basic {
        return (400, json!({"error":"network_mls_key_package_invalid"}));
    }
    let peer = credential.serialized_content();
    if peer == state.device_key_id.as_bytes() || group.contains_peer(peer) {
        return (409, json!({"error":"network_mls_member_exists"}));
    }
    let relay_peer = match relay_address {
        Some(uaid) => {
            let Some(peer) = std::str::from_utf8(peer).ok().filter(|peer| {
                !peer.is_empty()
                    && peer.len() <= 128
                    && peer.bytes().all(|byte| byte.is_ascii_graphic())
            }) else {
                return (400, json!({"error":"network_membership_route_invalid"}));
            };
            Some((peer, uaid))
        }
        None => None,
    };
    if state.mls_invite_receipts.len() >= MAX_NETWORK_INVITE_RECEIPTS {
        return (429, json!({"error":"network_invite_limit"}));
    }
    let (invite_id, invite) = make_invite(
        &state.device_secret,
        &network_id,
        &network.display_name,
        &encode(signer.public_key().as_ref()),
    );
    let Ok((commit, welcome)) = group.add_member_with_commit(&key_package) else {
        return (409, json!({"error":"network_mls_membership_change_failed"}));
    };
    let Ok(tree) = group.serialized_ratchet_tree() else {
        return (500, json!({"error":"network_mls_tree_serialize_failed"}));
    };
    let Ok(snapshot) = group.snapshot() else {
        return (500, json!({"error":"network_mls_snapshot_failed"}));
    };
    let mls_epoch = group.current_epoch();
    let update = signed_update(&signer, &network_id, mls_epoch, &commit);
    let relay_queued =
        match queue_configured_membership(&mut state, &network_id, &group, &update.commit, &signer)
        {
            Ok(queued) => queued,
            Err(answer) => return answer,
        };
    // The new member starts from its Welcome. Only existing members get this commit.
    if let Some((peer, uaid)) = relay_peer {
        if !group.contains_peer(peer.as_bytes()) {
            return (400, json!({"error":"network_membership_recipient_invalid"}));
        }
        if let Err(answer) = attach_invited_peer(home, &mut state, &network_id, peer, uaid) {
            return answer;
        }
    }
    if let Some(network) = network_mut(&mut state, &network_id) {
        network.mls_snapshot = Some(encode(&snapshot));
        network.mls_add_updates.push(update.clone());
        if network.mls_add_updates.len() > MEMBERSHIP_UPDATE_LIMIT {
            network.mls_add_updates.remove(0);
        }
    } else {
        return (404, json!({"error":"network_not_found"}));
    }
    let Some(expires_at) = invite["expires_at"].as_str().map(str::to_owned) else {
        return (500, json!({"error":"network_invite_invalid"}));
    };
    let response = json!({
            "network_id":network_id,"invite":invite,"commit":update.commit,
            "mls_commit_signature":update.mls_commit_signature,
            "welcome":encode(&welcome),"ratchet_tree":encode(&tree),
            "mls_material_signature":sign_owner_mls(&signer, &network_id, &[invite_id.as_bytes(), &welcome, &tree]),
            "mls_epoch":mls_epoch,"plaintext":false,"relay_enabled":relay_peer.is_some(),
            "relay_queued":relay_queued
    });
    state.mls_invite_receipts.push(MlsInviteReceipt {
        request_digest,
        expires_at,
        network_id,
        recipient_key_id: peer.to_vec(),
        response: Some(response.clone()),
    });
    if save(home, &state).is_err() {
        return (500, json!({"error":"network_state_write_failed"}));
    }
    (201, response)
}

pub(crate) fn remove_member(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    remove_member_enabled(home, body)
}

pub(super) fn remove_member_enabled(home: &Path, body: &Value) -> (u16, Value) {
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(network_id) = bounded_ascii(body.get("network_id"), 128) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(request_id) = bounded_ascii(body.get("request_id"), 128) else {
        return (400, json!({"error":"request_id_required"}));
    };
    let Some(member_index) = body.get("member_index").and_then(Value::as_u64) else {
        return (400, json!({"error":"member_index_required"}));
    };
    let Ok(member_index) = u32::try_from(member_index) else {
        return (400, json!({"error":"member_index_invalid"}));
    };
    let Some(request_epoch) = body.get("epoch").and_then(Value::as_u64) else {
        return (400, json!({"error":"epoch_required"}));
    };
    let mut state = load(home);
    let Some(network_index) = state
        .networks
        .iter()
        .position(|network| network.network_id == network_id)
    else {
        return (404, json!({"error":"network_not_found"}));
    };
    let signer = match owner_signer(&state, &state.networks[network_index]) {
        Ok(signer) => signer,
        Err(answer) => return answer,
    };
    if let Some(receipt) = state.networks[network_index]
        .mls_removal_receipts
        .iter()
        .find(|receipt| receipt.request_id == request_id)
    {
        if receipt.member_index != member_index || receipt.epoch != request_epoch {
            return (409, json!({"error":"network_mls_removal_request_conflict"}));
        }
        let Ok(commit) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&receipt.commit)
        else {
            return (409, json!({"error":"network_mls_state_invalid"}));
        };
        return (
            201,
            json!({"network_id":network_id,"commit":receipt.commit,"mls_commit_signature":sign_owner_mls(&signer, &network_id, &[&commit]),"mls_epoch":receipt.committed_epoch,"state":"member_removed","deduplicated":true,"plaintext":false,"relay_queued":receipt.relay_queued}),
        );
    }
    let mut group = match restore_group(&state, &network_id) {
        Ok(group) => group,
        Err(answer) => return answer,
    };
    let current_epoch = group.current_epoch();
    if current_epoch != request_epoch {
        return (
            409,
            json!({"error":"network_mls_epoch_conflict","current_epoch":current_epoch}),
        );
    }
    let Ok(commit) = group.remove_member_at(member_index) else {
        return (409, json!({"error":"network_mls_membership_change_failed"}));
    };
    let committed_epoch = group.current_epoch();
    let Ok(snapshot) = group.snapshot() else {
        return (500, json!({"error":"network_mls_snapshot_failed"}));
    };
    let commit_signature = sign_owner_mls(&signer, &network_id, &[&commit]);
    let commit = encode(&commit);
    let relay_queued =
        match queue_configured_membership(&mut state, &network_id, &group, &commit, &signer) {
            Ok(queued) => queued,
            Err(answer) => return answer,
        };
    for receipt in &mut state.mls_invite_receipts {
        if receipt.network_id == network_id && !group.contains_peer(&receipt.recipient_key_id) {
            receipt.response = None;
        }
    }
    let network = &mut state.networks[network_index];
    network.mls_snapshot = Some(encode(&snapshot));
    let receipt = MlsRemovalReceipt {
        request_id,
        member_index,
        epoch: request_epoch,
        committed_epoch,
        commit: commit.clone(),
        relay_queued: Some(relay_queued),
    };
    network.mls_removal_receipts.push(receipt);
    if network.mls_removal_receipts.len() > MEMBERSHIP_UPDATE_LIMIT {
        network.mls_removal_receipts.remove(0);
    }
    if save(home, &state).is_err() {
        return (500, json!({"error":"network_state_write_failed"}));
    }
    (
        201,
        json!({"network_id":network_id,"commit":commit,"mls_commit_signature":commit_signature,"mls_epoch":committed_epoch,"state":"member_removed","deduplicated":false,"plaintext":false,"relay_queued":relay_queued}),
    )
}

#[path = "mls_update_history.rs"]
mod update_history;
pub(crate) use update_history::membership_updates;

#[cfg(test)]
#[path = "mls_lifecycle_tests.rs"]
mod tests;

pub(crate) fn apply_commit(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    apply_membership_update(home, body)
}

fn apply_membership_update(home: &Path, body: &Value) -> (u16, Value) {
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(network_id) = bounded_ascii(body.get("network_id"), 128) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(commit) = decode(body.get("commit"), 128 * 1024) else {
        return (400, json!({"error":"network_mls_commit_invalid"}));
    };
    let Some(signature) = decode(body.get("mls_commit_signature"), 128) else {
        return (
            400,
            json!({"error":"network_mls_commit_signature_required"}),
        );
    };
    let mut state = load(home);
    let Some(network) = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
    else {
        return (404, json!({"error":"network_not_found"}));
    };
    if !owner_mls_signature_valid(network, &[&commit], &signature) {
        return (403, json!({"error":"network_mls_commit_signature_invalid"}));
    }
    persist_membership_update(home, &mut state, &network_id, &commit)
}

pub(super) fn apply_relay_membership(
    home: &Path,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    apply_relay_membership_enabled(home, envelope)
}

fn apply_relay_membership_enabled(
    home: &Path,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> (u16, Value) {
    if envelope.conversation_id.as_deref()
        != Some(guard_command::agent_network_transport::MEMBERSHIP_CONVERSATION_ID)
        || envelope.validate().is_err()
    {
        return (400, json!({"error":"network_membership_envelope_invalid"}));
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !guard_contracts::envelope_lifetime_valid(envelope, std::time::SystemTime::now()) {
        return (400, json!({"error":"message_expired_or_invalid_lifetime"}));
    }
    let mut state = load(home);
    let network_id = &envelope.network_id;
    if envelope.recipient_key_id != state.device_key_id {
        return (403, json!({"error":"network_membership_recipient_invalid"}));
    }
    let Some(network) = state
        .networks
        .iter()
        .find(|network| &network.network_id == network_id)
    else {
        return (404, json!({"error":"network_not_found"}));
    };
    let decode_wire = |value: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value);
    let signature_valid = network.owner_public_key.as_deref().is_some_and(|key| {
        match (decode_wire(key), decode_wire(&envelope.signature)) {
            (Ok(key), Ok(signature)) => UnparsedPublicKey::new(&ED25519, key)
                .verify(&envelope_signing_bytes(envelope), &signature)
                .is_ok(),
            _ => false,
        }
    });
    if !signature_valid {
        return (403, json!({"error":"network_mls_commit_signature_invalid"}));
    }
    let Ok(commit) = decode_wire(&envelope.ciphertext) else {
        return (400, json!({"error":"network_mls_commit_invalid"}));
    };
    if private_commit_epoch(&commit, network_id.as_bytes()) != Some(envelope.epoch) {
        return (400, json!({"error":"network_mls_commit_invalid"}));
    }
    persist_membership_update(home, &mut state, network_id, &commit)
}

fn persist_membership_update(
    home: &Path,
    state: &mut State,
    network_id: &str,
    commit: &[u8],
) -> (u16, Value) {
    let commit_sha256 = hex::encode(Sha256::digest(commit));
    if let Some(receipt) = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
        .into_iter()
        .flat_map(|network| &network.mls_received_updates)
        .find(|update| update.commit_sha256 == commit_sha256)
    {
        return (
            202,
            json!({"network_id":network_id,"mls_epoch":receipt.epoch,"state":"committed","deduplicated":true,"plaintext":false}),
        );
    }
    let mut group = match restore_group(state, network_id) {
        Ok(group) => group,
        Err(answer) => return answer,
    };
    if group.has_applied_commit(commit) {
        if let Some(epoch) = private_commit_epoch(commit, network_id.as_bytes()) {
            return (
                202,
                json!({"network_id":network_id,"mls_epoch":epoch,"state":"committed","deduplicated":true,"plaintext":false}),
            );
        }
    }
    if group.apply_commit(commit).is_err() {
        return (409, json!({"error":"network_mls_commit_rejected"}));
    }
    let mls_epoch = group.current_epoch();
    let Ok(snapshot) = group.snapshot() else {
        return (500, json!({"error":"network_mls_snapshot_failed"}));
    };
    if let Some(network) = network_mut(state, network_id) {
        network.mls_snapshot = Some(encode(&snapshot));
        network.mls_received_updates.push(MlsReceivedUpdate {
            commit_sha256,
            epoch: mls_epoch,
        });
        if network.mls_received_updates.len() > MEMBERSHIP_UPDATE_LIMIT {
            network.mls_received_updates.remove(0);
        }
    }
    if save(home, state).is_err() {
        return (500, json!({"error":"network_state_write_failed"}));
    }
    (
        202,
        json!({"network_id":network_id,"mls_epoch":mls_epoch,"state":"committed","deduplicated":false,"plaintext":false}),
    )
}

pub(crate) fn join_material(
    state: &mut State,
    network_id: &str,
    invite_id: &str,
    welcome: &[u8],
    tree: &[u8],
    signature: &[u8],
) -> Result<(), (u16, Value)> {
    let network = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| (404, json!({"error":"network_not_found"})))?;
    if !owner_mls_signature_valid(network, &[invite_id.as_bytes(), welcome, tree], signature) {
        return Err((
            403,
            json!({"error":"network_mls_material_signature_invalid"}),
        ));
    }
    let member_snapshot = state
        .mls_member_snapshot
        .as_deref()
        .and_then(|value| decode(Some(&json!(value)), 8 * 1024 * 1024))
        .ok_or_else(|| (409, json!({"error":"network_mls_key_package_required"})))?;
    let member =
        LocalMlsMember::from_encrypted_snapshot(state.device_key_id.as_bytes(), &member_snapshot)
            .map_err(|_| (409, json!({"error":"network_mls_identity_invalid"})))?;
    let group = join_group_from_serialized(member, welcome, network_id.as_bytes(), tree)
        .map_err(|_| (403, json!({"error":"network_mls_welcome_invalid"})))?;
    let snapshot = group
        .snapshot()
        .map_err(|_| (500, json!({"error":"network_mls_snapshot_failed"})))?;
    let network = network_mut(state, network_id)
        .ok_or_else(|| (404, json!({"error":"network_not_found"})))?;
    network.mls_snapshot = Some(encode(&snapshot));
    Ok(())
}

pub(crate) fn encrypt(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    encrypt_enabled(home, body)
}

fn encrypt_enabled(home: &Path, body: &Value) -> (u16, Value) {
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(network_id) = bounded_ascii(body.get("network_id"), 128) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let (context, plaintext) = if let Some(input) = body.get("context") {
        if !body.as_object().is_some_and(|fields| fields.len() == 2) {
            return (400, json!({"error":"validation_failed"}));
        }
        let Ok(delivery) =
            serde_json::from_value::<guard_contracts::AgentNetworkContextDeliveryV1>(input.clone())
        else {
            return (400, json!({"error":"validation_failed"}));
        };
        if delivery.package.validate().is_err()
            || !super::context::context_is_current(&delivery.package, chrono::Utc::now())
        {
            return (400, json!({"error":"network_context_package_invalid"}));
        }
        let Ok(bytes) = serde_json::to_vec(&delivery) else {
            return (400, json!({"error":"network_context_package_invalid"}));
        };
        (Some(delivery), Zeroizing::new(bytes))
    } else {
        let Some(bytes) = decode(body.get("plaintext"), 64 * 1024) else {
            return (400, json!({"error":"network_mls_plaintext_invalid"}));
        };
        (None, Zeroizing::new(bytes))
    };
    let mut state = load(home);
    let mut group = match restore_group(&state, &network_id) {
        Ok(group) => group,
        Err(answer) => return answer,
    };
    if context
        .as_ref()
        .is_some_and(|delivery| !group.contains_peer(delivery.recipient_key_id.as_bytes()))
    {
        return (
            403,
            json!({"error":"network_context_recipient_unavailable"}),
        );
    }
    let Ok(ciphertext) = group.encrypt(&plaintext) else {
        return (409, json!({"error":"network_mls_encrypt_failed"}));
    };
    let mls_epoch = group.current_epoch();
    let response = if let Some(delivery) = context {
        let envelope = match super::context::prepare_context_envelope(
            &network_id,
            &state.device_key_id,
            delivery.recipient_key_id,
            &group,
            &ciphertext,
        ) {
            Ok(envelope) => envelope,
            Err(answer) => return answer,
        };
        json!({"envelope":envelope,"plaintext":false})
    } else {
        json!({"network_id":network_id,"ciphertext":encode(&ciphertext),"mls_epoch":mls_epoch,"plaintext":false})
    };
    let Ok(snapshot) = group.snapshot() else {
        return (500, json!({"error":"network_mls_snapshot_failed"}));
    };
    if let Some(network) = network_mut(&mut state, &network_id) {
        network.mls_snapshot = Some(encode(&snapshot));
    }
    if save(home, &state).is_err() {
        return (500, json!({"error":"network_state_write_failed"}));
    }
    (200, response)
}

pub(crate) fn decrypt_message(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(network_id) = bounded_ascii(body.get("network_id"), 128) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(ciphertext) = decode(body.get("ciphertext"), 128 * 1024) else {
        return (400, json!({"error":"network_mls_ciphertext_invalid"}));
    };
    let mut state = load(home);
    let mut group = match restore_group(&state, &network_id) {
        Ok(group) => group,
        Err(answer) => return answer,
    };
    let Ok(plaintext) = decrypt(&mut group, &ciphertext) else {
        return (403, json!({"error":"network_mls_decrypt_failed"}));
    };
    let mls_epoch = group.current_epoch();
    let Ok(snapshot) = group.snapshot() else {
        return (500, json!({"error":"network_mls_snapshot_failed"}));
    };
    if let Some(network) = network_mut(&mut state, &network_id) {
        network.mls_snapshot = Some(encode(&snapshot));
    }
    if save(home, &state).is_err() {
        return (500, json!({"error":"network_state_write_failed"}));
    }
    (
        200,
        json!({"network_id":network_id,"plaintext":encode(&plaintext),"mls_epoch":mls_epoch}),
    )
}
