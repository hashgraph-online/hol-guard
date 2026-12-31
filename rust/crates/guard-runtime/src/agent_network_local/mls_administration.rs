//! Local key packages and owner-authorized membership mutations.
use super::super::broker::membership_outbox::{
    attach_invited_peer, invite_options, queue_configured_membership, valid_recipient_uaid,
};
use super::super::broker::preferred_relay_address;
use super::super::core::make_invite;
use super::*;
use openmls::prelude::tls_codec::Serialize as TlsSerialize;
use openmls::prelude::CredentialType;

pub(crate) fn key_package(home: &Path) -> (u16, Value) {
    issue_package(home, None)
}

pub(in super::super) fn inbox_package(home: &Path, profile: &str) -> (u16, Value) {
    issue_package(home, Some(profile))
}

fn issue_package(home: &Path, profile: Option<&str>) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let member = match state.mls_member_snapshot.as_deref() {
        Some(_) => match pending_member(&state) {
            Ok(member) => member,
            Err(_) => return (409, json!({"error":"network_mls_identity_invalid"})),
        },
        None => match LocalMlsMember::new(state.device_key_id.as_bytes()) {
            Ok(member) => member,
            Err(_) => return (500, json!({"error":"network_mls_identity_failed"})),
        },
    };
    let now = chrono::Utc::now().timestamp();
    if let (Some(id), Some((bound, created, public))) = (profile, &state.inbox_offer) {
        if id == bound && (0..600).contains(&now.saturating_sub(*created)) {
            return (
                200,
                json!({"key_package":public,"device_key_id":state.device_key_id}),
            );
        }
    }
    let Ok(bundle) = member.key_package() else {
        return (500, json!({"error":"network_mls_key_package_failed"}));
    };
    let Ok(snapshot) = member.encrypted_snapshot() else {
        return (500, json!({"error":"network_mls_identity_failed"}));
    };
    state.mls_member_snapshot = Some(encode(&snapshot));
    let Ok(serialized) = bundle.key_package().tls_serialize_detached() else {
        return (500, json!({"error":"network_mls_key_package_failed"}));
    };
    if let Some(id) = profile {
        state.inbox_offer = Some((id.to_owned(), now, encode(&serialized)));
    }
    if save(home, &state).is_err() {
        return (500, json!({"error":"network_state_write_failed"}));
    }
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

pub(in super::super) fn add_member_enabled(home: &Path, body: &Value) -> (u16, Value) {
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(network_id) = bounded_ascii(body.get("network_id"), 128) else {
        return (400, json!({"error":"validation_failed"}));
    };
    // A receipt lookup never supplies an admission package, so older daemons
    // reject it instead of adding a member after an interrupted approval.
    let (package, lookup) = match (body.get("key_package"), body.get("receipt_for_package")) {
        (Some(package), None) => (package, false),
        (None, Some(package)) => (package, true),
        _ => return (400, json!({"error":"network_mls_key_package_invalid"})),
    };
    let Some(key_package_bytes) = decode(Some(package), 32 * 1024) else {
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
    let direct = match body.get("deliver_invite") {
        None | Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) if relay_address.is_some() => true,
        _ => return (400, json!({"error":"network_membership_route_invalid"})),
    };
    let (owner_questions, label) = match invite_options(body, direct) {
        Ok(options) => options,
        Err(error) => return error,
    };
    let mut identity = vec![
        json!(network_id),
        json!(hex::encode(Sha256::digest(&key_package_bytes))),
        json!(relay_address),
    ];
    if direct {
        identity.push(json!(true));
    }
    if owner_questions {
        identity.push(json!("owner-questions-v1"));
    }
    let request_digest = hex::encode(Sha256::digest(json!(identity).to_string()));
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
            return (if lookup { 200 } else { 201 }, response.clone());
        }
        return (409, json!({"error":"network_invite_no_longer_active"}));
    }
    if lookup {
        return (404, json!({"error":"network_invite_receipt_unavailable"}));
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
    let (invite_id, mut invite) = make_invite(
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
    let relay_queued = match queue_configured_membership(
        &mut state,
        &network_id,
        &group,
        &update.commit,
        &signer,
        None,
    ) {
        Ok(queued) => queued,
        Err(answer) => return answer,
    };
    // The new member starts from its Welcome. Only existing members get this commit.
    if let Some((peer, uaid)) = relay_peer {
        if !group.contains_peer(peer.as_bytes()) {
            return (400, json!({"error":"network_membership_recipient_invalid"}));
        }
        match attach_invited_peer(home, &mut state, &network_id, peer, uaid, None) {
            Err(answer) => return answer,
            Ok(None) if owner_questions => {
                return (409, json!({"error":"network_reply_route_invalid"}))
            }
            Ok(None) => (),
            Ok(Some(owner)) => {
                let device = &state.device_key_id;
                let signature = sign_owner_mls(
                    &signer,
                    &network_id,
                    &reply_binding(&invite_id, device, &owner, uaid, owner_questions),
                );
                invite["reply_route"] = json!({
                    "device":device, "owner":owner, "recipient":uaid, "signature":signature
                });
                if owner_questions {
                    invite["reply_route"]["owner_questions"] = json!(true);
                }
                if owner_questions || label.is_some() {
                    let Some(route) = network_mut(&mut state, &network_id)
                        .and_then(|n| n.membership_routing.as_mut())
                    else {
                        return (409, json!({"error":"network_reply_route_invalid"}));
                    };
                    route.remember_invite(peer, uaid, owner_questions, label);
                }
            }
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
    reset_send_window(&mut state, &network_id, group.current_epoch());
    let Some(expires_at) = invite["expires_at"].as_str().map(str::to_owned) else {
        return (500, json!({"error":"network_invite_invalid"}));
    };
    let mut response = json!({
            "network_id":network_id,"invite":invite,"commit":update.commit,
            "mls_commit_signature":update.mls_commit_signature,
            "welcome":encode(&welcome),"ratchet_tree":encode(&tree),
            "mls_material_signature":sign_owner_mls(&signer, &network_id, &[invite_id.as_bytes(), &welcome, &tree]),
            "mls_epoch":mls_epoch,"plaintext":false,"relay_enabled":relay_peer.is_some(),
            "relay_queued":relay_queued
    });
    if let Some((peer, address)) = relay_peer.filter(|_| direct) {
        if let Err(answer) = super::super::broker::membership_outbox::direct_invite::queue_invite(
            &mut state,
            &group,
            &key_package,
            &signer,
            (peer, address),
            &response,
        ) {
            return answer;
        }
        response["invite_queued"] = json!(true);
    }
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

pub(in super::super) fn remove_member_enabled(home: &Path, body: &Value) -> (u16, Value) {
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
    if let Some(code) = body.get("device_code") {
        if !group.device_codes().any(|(index, own, current)| {
            !own && index == member_index && code.as_str() == Some(current.as_str())
        }) {
            return (409, json!({"error":"network_device_changed"}));
        }
    }
    let removed_peer = group.peer_at(member_index);
    let Ok(commit) = group.remove_member_at(member_index) else {
        return (409, json!({"error":"network_mls_membership_change_failed"}));
    };
    let committed_epoch = group.current_epoch();
    let Ok(snapshot) = group.snapshot() else {
        return (500, json!({"error":"network_mls_snapshot_failed"}));
    };
    let commit_signature = sign_owner_mls(&signer, &network_id, &[&commit]);
    let commit = encode(&commit);
    let relay_queued = match queue_configured_membership(
        &mut state,
        &network_id,
        &group,
        &commit,
        &signer,
        removed_peer.as_deref(),
    ) {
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
    reset_send_window(&mut state, &network_id, committed_epoch);
    if save(home, &state).is_err() {
        return (500, json!({"error":"network_state_write_failed"}));
    }
    (
        201,
        json!({"network_id":network_id,"commit":commit,"mls_commit_signature":commit_signature,"mls_epoch":committed_epoch,"state":"member_removed","deduplicated":false,"plaintext":false,"relay_queued":relay_queued}),
    )
}

pub(crate) fn rotate_application_epoch(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    rotate_application_epoch_enabled(home, body)
}

pub(in super::super) fn rotate_application_epoch_enabled(
    home: &Path,
    body: &Value,
) -> (u16, Value) {
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(network_id) = bounded_ascii(body.get("network_id"), 128) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let Some(expected_epoch) = body.get("mls_epoch").and_then(Value::as_u64) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let mut state = load(home);
    if state.recovery.required {
        return (409, json!({"error":"network_recovery_required"}));
    }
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
    if group.current_epoch() != expected_epoch {
        return (409, json!({"error":"network_mls_epoch_changed"}));
    }
    let Ok(commit) = group.self_update() else {
        return (409, json!({"error":"network_mls_update_failed"}));
    };
    let Ok(snapshot) = group.snapshot() else {
        return (500, json!({"error":"network_mls_snapshot_failed"}));
    };
    let epoch = group.current_epoch();
    let update = signed_update(&signer, &network_id, epoch, &commit);
    let relay_queued = match queue_configured_membership(
        &mut state,
        &network_id,
        &group,
        &update.commit,
        &signer,
        None,
    ) {
        Ok(queued) => queued,
        Err(answer) => return answer,
    };
    let Some(network) = network_mut(&mut state, &network_id) else {
        return (404, json!({"error":"network_not_found"}));
    };
    network.mls_snapshot = Some(encode(&snapshot));
    network.mls_add_updates.push(update.clone());
    if network.mls_add_updates.len() > MEMBERSHIP_UPDATE_LIMIT {
        network.mls_add_updates.remove(0);
    }
    reset_send_window(&mut state, &network_id, epoch);
    if let Err(error) = save(home, &state) {
        return (500, json!({"error":error}));
    }
    (
        201,
        json!({"network_id":network_id,"state":"committed","mls_epoch":epoch,"commit":update.commit,
        "mls_commit_signature":update.mls_commit_signature,"relay_queued":relay_queued,"plaintext":false}),
    )
}
