use super::core::{gate, invite_key_pair, load, save};
use super::delivery::{bounded_ascii, envelope_signing_bytes};
use super::*;
#[cfg(test)]
use crate::agent_network_mls::join_group_from_serialized;
use crate::agent_network_mls::{private_commit_epoch, LocalMlsGroup, LocalMlsMember};
use base64::Engine;

const MEMBERSHIP_UPDATE_LIMIT: usize = 32;
/// OpenMLS's default forward-distance window covers 1,000 skipped generations.
pub(super) const APPLICATION_SENDS_PER_EPOCH: u16 = 1000;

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

// Removed devices keep their snapshot for update receipts and replay detection.
// Restoring that snapshot alone does not authorize new activity.
pub(super) fn active_member(state: &State, network_id: &str) -> bool {
    !state.recovery.required
        && restore_group(state, network_id).is_ok_and(|group| group.require_active().is_ok())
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

#[path = "mls_administration.rs"]
mod administration;
pub(super) use administration::inbox_package;
pub(crate) use administration::{add_member, key_package, remove_member, rotate_application_epoch};
#[cfg(test)]
pub(super) use administration::{
    add_member_enabled, remove_member_enabled, rotate_application_epoch_enabled,
};

#[path = "mls_update_history.rs"]
mod update_history;
pub(crate) use update_history::membership_updates;

#[cfg(test)]
#[path = "mls_membership_tests.rs"]
mod membership_tests;
#[cfg(test)]
#[path = "mls_lifecycle_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "work/incoming_tests.rs"]
mod work_tests;
#[cfg(test)]
pub(crate) use work_tests::deliver_test_document;

pub(super) fn reset_send_window(state: &mut State, id: &str, epoch: u64) {
    state
        .mls_send_windows
        .insert(id.into(), MlsSendWindow { epoch, prepared: 0 });
}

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
    // A preview never acknowledges delivery. Only a joined group with
    // the same pinned owner can retire its encrypted invitation.
    if envelope.epoch == 0 && network.mls_snapshot.is_some() {
        return (202, json!({"mls_epoch":0}));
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
    reset_send_window(state, network_id, mls_epoch);
    if save(home, state).is_err() {
        return (500, json!({"error":"network_state_write_failed"}));
    }
    (
        202,
        json!({"network_id":network_id,"mls_epoch":mls_epoch,"state":"committed","deduplicated":false,"plaintext":false}),
    )
}

pub(super) fn pending_member(state: &State) -> Result<LocalMlsMember, (u16, Value)> {
    let snapshot = state
        .mls_member_snapshot
        .as_deref()
        .and_then(|value| decode(Some(&json!(value)), 8 * 1024 * 1024))
        .map(Zeroizing::new)
        .ok_or_else(|| (409, json!({"error":"network_mls_key_package_required"})))?;
    LocalMlsMember::from_encrypted_snapshot(state.device_key_id.as_bytes(), &snapshot)
        .map_err(|_| (409, json!({"error":"network_mls_identity_invalid"})))
}

fn reply_binding<'a>(
    invite: &'a str,
    device: &'a str,
    owner: &'a str,
    recipient: &'a str,
    owner_questions: bool,
) -> [&'a [u8]; 5] {
    [
        if owner_questions {
            b"guard-cluster-owner-questions/v1"
        } else {
            b"guard-cluster-reply/v1"
        },
        invite.as_bytes(),
        device.as_bytes(),
        owner.as_bytes(),
        recipient.as_bytes(),
    ]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplyRoute {
    #[serde(default)]
    owner_questions: bool,
    device: String,
    owner: String,
    recipient: String,
    signature: String,
}

pub(crate) fn join_material(
    home: &Path,
    state: &mut State,
    network_id: &str,
    invite_id: &str,
    welcome: &[u8],
    tree: &[u8],
    material: (&[u8], Option<&Value>),
) -> Result<(), (u16, Value)> {
    let (signature, reply_route) = material;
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
    let member = pending_member(state)?;
    let group = member
        .accept_invitation(welcome, network_id.as_bytes(), tree)
        .map_err(|_| (403, json!({"error":"network_mls_welcome_invalid"})))?;
    if let Some(raw) = reply_route {
        let invalid = || (403, json!({"error":"network_reply_route_invalid"}));
        let route: ReplyRoute = serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
        let proof = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&route.signature)
            .map_err(|_| invalid())?;
        let binding = reply_binding(
            invite_id,
            &route.device,
            &route.owner,
            &route.recipient,
            route.owner_questions,
        );
        if !owner_mls_signature_valid(network, &binding, &proof)
            || !group.contains_peer(route.device.as_bytes())
            || route.device == state.device_key_id
        {
            return Err(invalid());
        }
        // Never silently switch profiles while accepting an addressed invitation.
        super::broker::membership_outbox::attach_invited_peer(
            home,
            state,
            network_id,
            &route.device,
            &route.owner,
            Some(&route.recipient),
        )?;
        if let Some((scope, _, _)) = &state.inbox_offer {
            state.inbox_endpoint = Some(super::broker::inbox_setup::Endpoint::new(
                scope,
                network_id,
                route.device,
                route.owner,
                route.recipient,
                route.owner_questions,
            ));
        }
    }
    let remaining = Zeroizing::new(
        member
            .encrypted_snapshot()
            .map_err(|_| (500, json!({"error":"network_mls_snapshot_failed"})))?,
    );
    state.mls_member_snapshot = Some(encode(&remaining));
    state.inbox_offer = None;
    let snapshot = group
        .snapshot()
        .map_err(|_| (500, json!({"error":"network_mls_snapshot_failed"})))?;
    let network = network_mut(state, network_id)
        .ok_or_else(|| (404, json!({"error":"network_not_found"})))?;
    network.mls_snapshot = Some(encode(&snapshot));
    reset_send_window(state, network_id, group.current_epoch());
    Ok(())
}

#[path = "mls_messages.rs"]
mod messages;
#[cfg(test)]
use messages::encrypt_enabled;
pub(super) use messages::encrypt_peer;
pub(crate) use messages::{decrypt_message, encrypt};
