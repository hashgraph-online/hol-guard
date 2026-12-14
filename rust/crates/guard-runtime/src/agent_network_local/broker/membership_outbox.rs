use super::*;
use crate::agent_network_local::core::{load, save};
use crate::agent_network_local::delivery::envelope_signing_bytes;
use crate::agent_network_local::mls_lifecycle::{owner_signer, restore_group};
use crate::agent_network_mls::{private_commit_epoch, LocalMlsGroup};

const OUTBOX_LIMIT: usize = 512;
const FLUSH_LIMIT: usize = 4;
const PEER_ROUTE_LIMIT: usize = 64;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MembershipRouting {
    runtime_id: String,
    recipients: Vec<MembershipDestination>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MembershipDestination {
    recipient_key_id: String,
    recipient_uaid: String,
}

impl MembershipRouting {
    pub(in crate::agent_network_local) fn context_recipients(&self) -> Vec<Value> {
        self.recipients.iter().map(|recipient| {
            json!({"key_id":recipient.recipient_key_id,"uaid":recipient.recipient_uaid})
        }).collect()
    }

    pub(super) fn context_address(&self, recipient_key_id: &str) -> Option<(&str, &str)> {
        let recipient = self
            .recipients
            .iter()
            .find(|recipient| recipient.recipient_key_id == recipient_key_id)?;
        Some((&self.runtime_id, &recipient.recipient_uaid))
    }
}

struct RetainedCommit<'a> {
    network_id: &'a str,
    epoch: u64,
    ciphertext: &'a str,
    signer: &'a Ed25519KeyPair,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingMembership {
    runtime_id: String,
    recipient_uaid: String,
    envelope: AgentNetworkCiphertextEnvelopeV1,
    acknowledged: bool,
    last_attempt: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeliveryReceipt {
    message_id: String,
    state: String,
    ciphertext: bool,
}

fn failure(status: u16, code: &'static str) -> (u16, Value) {
    (status, json!({"error":code}))
}

fn owner_for_peer(
    state: &State,
    network_id: &str,
    peer: &str,
    pending: Option<&PendingMembership>,
) -> Result<Ed25519KeyPair, (u16, Value)> {
    let network = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| failure(404, "network_not_found"))?;
    let signer = owner_signer(state, network)?;
    if !restore_group(state, network_id)?.contains_peer(peer.as_bytes())
        && !pending.is_some_and(|entry| pending_removal(network, entry, &signer))
    {
        return Err(failure(403, "network_membership_recipient_invalid"));
    }
    Ok(signer)
}

fn refresh_envelope(
    envelope: &mut AgentNetworkCiphertextEnvelopeV1,
    signer: &Ed25519KeyPair,
) -> Result<(), (u16, Value)> {
    crate::agent_network_local::delivery::stamp_envelope(envelope, None)?;
    envelope.signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(signer.sign(&envelope_signing_bytes(envelope)).as_ref());
    envelope
        .validate()
        .map_err(|_| failure(400, "network_membership_envelope_invalid"))
}

pub(in crate::agent_network_local) fn valid_recipient_uaid(uaid: &str) -> bool {
    static ADDRESS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    (6..=512).contains(&uaid.len())
        && ADDRESS.get_or_init(|| {
            regex::Regex::new(r"^uaid:[A-Za-z0-9:._-]+(?:;[A-Za-z][A-Za-z0-9_-]*=(?:[A-Za-z0-9:._@~-]|%[0-9A-Fa-f]{2})+)*$")
                .expect("Network UAID format")
        }).is_match(uaid)
}

pub(in crate::agent_network_local) fn attach_invited_peer(
    home: &Path,
    state: &mut State,
    network_id: &str,
    peer: &str,
    uaid: &str,
) -> Result<(), (u16, Value)> {
    let existing = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
        .and_then(|network| network.membership_routing.as_ref());
    let grant = match existing {
        Some(route) => read_grant(&mut EncryptedFileSecretStore::new(home), &route.runtime_id),
        None => preferred_addressed_grant(home, state),
    }
    .ok_or_else(|| failure(409, "broker_pairing_required"))?;
    let network = state
        .networks
        .iter_mut()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| failure(404, "network_not_found"))?;
    let route = network
        .membership_routing
        .get_or_insert_with(|| MembershipRouting {
            runtime_id: grant.runtime_id.clone(),
            recipients: Vec::new(),
        });
    if !valid_recipient_uaid(uaid)
        || grant.relay_uaid.as_deref() == Some(uaid)
        || route.recipients.len() >= PEER_ROUTE_LIMIT
        || route
            .recipients
            .iter()
            .any(|recipient| recipient.recipient_key_id == peer || recipient.recipient_uaid == uaid)
    {
        return Err(failure(409, "network_membership_route_invalid"));
    }
    route.recipients.push(MembershipDestination {
        recipient_key_id: peer.to_owned(),
        recipient_uaid: uaid.to_owned(),
    });
    Ok(())
}

fn configure(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    let grant = load_grant(home, body)?;
    let network_id = bounded_ascii(body.get("network_id"), 128)
        .ok_or_else(|| failure(400, "network_membership_route_invalid"))?;
    let recipients: Vec<MembershipDestination> = body
        .get("recipients")
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .filter(|routes: &Vec<MembershipDestination>| routes.len() <= PEER_ROUTE_LIMIT)
        .ok_or_else(|| failure(400, "network_membership_route_invalid"))?;
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let network = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| failure(404, "network_not_found"))?;
    let signer = owner_signer(&state, network)?;
    let group = restore_group(&state, &network_id)?;
    let mut devices = std::collections::HashSet::new();
    let mut uaids = std::collections::HashSet::new();
    for recipient in &recipients {
        if !group.contains_peer(recipient.recipient_key_id.as_bytes())
            || !valid_recipient_uaid(&recipient.recipient_uaid)
            || !devices.insert(&recipient.recipient_key_id)
            || !uaids.insert(&recipient.recipient_uaid)
        {
            return Err(failure(400, "network_membership_route_invalid"));
        }
    }
    let count = recipients.len();
    let dropped = reconcile_deliveries(
        &mut state,
        &network_id,
        &grant.runtime_id,
        &recipients,
        &signer,
    )?;
    let network = state
        .networks
        .iter_mut()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| failure(404, "network_not_found"))?;
    network.membership_routing = (count != 0).then(|| MembershipRouting {
        runtime_id: grant.runtime_id.clone(),
        recipients,
    });
    save(home, &state).map_err(|code| failure(500, code))?;
    Ok(json!({"recipient_count":count,"discarded_pending":dropped}))
}

// Preserve queued epochs for the same confirmed recipient. A route moved to
// another sender needs a new transport ID because broker receipts bind the
// original ID to the original sender.
fn reconcile_deliveries(
    state: &mut State,
    network_id: &str,
    runtime_id: &str,
    recipients: &[MembershipDestination],
    signer: &Ed25519KeyPair,
) -> Result<usize, (u16, Value)> {
    let mut discarded = 0;
    let mut entries = Vec::with_capacity(state.membership_outbox.len());
    for mut entry in std::mem::take(&mut state.membership_outbox) {
        if entry.envelope.network_id != network_id {
            entries.push(entry);
            continue;
        }
        if !recipients.iter().any(|recipient| {
            recipient.recipient_key_id == entry.envelope.recipient_key_id
                && recipient.recipient_uaid == entry.recipient_uaid
        }) {
            discarded += usize::from(!entry.acknowledged);
            continue;
        }
        if entry.runtime_id != runtime_id {
            entry.runtime_id = runtime_id.to_owned();
            if !entry.acknowledged {
                refresh_envelope(&mut entry.envelope, signer)?;
                entry.last_attempt = None;
            }
        }
        entries.push(entry);
    }
    state.membership_outbox = entries;
    Ok(discarded)
}

// Only the original owner-signed removal may outlive a route. Never renew it.
fn pending_removal(network: &Network, entry: &PendingMembership, signer: &Ed25519KeyPair) -> bool {
    let envelope = &entry.envelope;
    !entry.acknowledged
        && envelope.network_id == network.network_id
        && envelope.conversation_id.as_deref()
            == Some(agent_network_transport::MEMBERSHIP_CONVERSATION_ID)
        && not_expired(&envelope.expires_at)
        && network.mls_removal_receipts.iter().any(|receipt| {
            receipt.committed_epoch == envelope.epoch && receipt.commit == envelope.ciphertext
        })
        && envelope.signature
            == base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(signer.sign(&envelope_signing_bytes(envelope)).as_ref())
}

pub(in crate::agent_network_local) fn queue_configured_membership(
    state: &mut State,
    network_id: &str,
    group: &LocalMlsGroup,
    ciphertext: &str,
    signer: &Ed25519KeyPair,
    removed_peer: Option<&[u8]>,
) -> Result<bool, (u16, Value)> {
    let network = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| failure(404, "network_not_found"))?;
    state.membership_outbox.retain(|entry| {
        entry.envelope.network_id != network_id
            || group.contains_peer(entry.envelope.recipient_key_id.as_bytes())
            || (Some(entry.envelope.recipient_key_id.as_bytes()) != removed_peer
                && pending_removal(network, entry, signer))
    });
    let Some(mut routing) = network.membership_routing.clone() else {
        return Ok(false);
    };
    let wire = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(ciphertext)
        .map_err(|_| failure(409, "network_mls_state_invalid"))?;
    if private_commit_epoch(&wire, network_id.as_bytes()) != Some(group.current_epoch()) {
        return Err(failure(409, "network_mls_state_invalid"));
    }
    let final_route = routing
        .recipients
        .iter()
        .find(|recipient| {
            Some(recipient.recipient_key_id.as_bytes()) == removed_peer
                && !group.contains_peer(recipient.recipient_key_id.as_bytes())
        })
        .cloned();
    routing
        .recipients
        .retain(|recipient| group.contains_peer(recipient.recipient_key_id.as_bytes()));
    if let Some(network) = state
        .networks
        .iter_mut()
        .find(|network| network.network_id == network_id)
    {
        network.membership_routing = (!routing.recipients.is_empty()).then(|| routing.clone());
    }
    if routing.recipients.is_empty() && final_route.is_none() {
        return Ok(false);
    }
    let unacknowledged = state
        .membership_outbox
        .iter()
        .filter(|entry| !entry.acknowledged)
        .count();
    if unacknowledged + routing.recipients.len() > OUTBOX_LIMIT {
        // Membership changes are local operations. Their signed update is
        // still retained for manual delivery if the relay has no space.
        return Ok(false);
    }
    let commit = RetainedCommit {
        network_id,
        epoch: group.current_epoch(),
        ciphertext,
        signer,
    };
    for recipient in &routing.recipients {
        append_delivery(state, &routing.runtime_id, recipient, &commit)?;
    }
    if let Some(recipient) = final_route {
        if unacknowledged + routing.recipients.len() >= OUTBOX_LIMIT {
            return Ok(false);
        }
        append_delivery(state, &routing.runtime_id, &recipient, &commit)?;
    }
    Ok(true)
}

fn queue(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    let grant = load_grant(home, body)?;
    let (Some(network_id), Some(peer), Some(uaid), Some(epoch)) = (
        bounded_ascii(body.get("network_id"), 128),
        bounded_ascii(body.get("recipient_key_id"), 128),
        bounded_ascii(body.get("recipient_uaid"), 512),
        body.get("epoch").and_then(Value::as_u64),
    ) else {
        return Err(failure(400, "network_membership_route_invalid"));
    };
    if !valid_recipient_uaid(&uaid) {
        return Err(failure(400, "network_membership_route_invalid"));
    }
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let signer = owner_for_peer(&state, &network_id, &peer, None)?;
    if let Some(entry) = state.membership_outbox.iter().find(|entry| {
        entry.envelope.network_id == network_id
            && entry.envelope.recipient_key_id == peer
            && entry.envelope.epoch == epoch
    }) {
        if entry.runtime_id != grant.runtime_id || entry.recipient_uaid != uaid {
            return Err(failure(409, "network_membership_route_conflict"));
        }
        return Ok(json!({
            "message_id":entry.envelope.message_id,
            "acknowledged":entry.acknowledged,
            "deduplicated":true
        }));
    }
    let network = state
        .networks
        .iter()
        .find(|network| network.network_id == network_id)
        .ok_or_else(|| failure(404, "network_not_found"))?;
    let commit = network
        .mls_add_updates
        .iter()
        .find(|update| update.mls_epoch == epoch)
        .map(|update| update.commit.clone())
        .or_else(|| {
            network
                .mls_removal_receipts
                .iter()
                .find(|receipt| receipt.committed_epoch == epoch)
                .map(|receipt| receipt.commit.clone())
        })
        .ok_or_else(|| failure(404, "network_mls_commit_not_retained"))?;
    let wire = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&commit)
        .map_err(|_| failure(409, "network_mls_state_invalid"))?;
    if private_commit_epoch(&wire, network_id.as_bytes()) != Some(epoch) {
        return Err(failure(409, "network_mls_state_invalid"));
    }
    let recipient = MembershipDestination {
        recipient_key_id: peer,
        recipient_uaid: uaid,
    };
    let commit = RetainedCommit {
        network_id: &network_id,
        epoch,
        ciphertext: &commit,
        signer: &signer,
    };
    let message_id = append_delivery(&mut state, &grant.runtime_id, &recipient, &commit)?;
    save(home, &state).map_err(|code| failure(500, code))?;
    Ok(json!({"message_id":message_id,"acknowledged":false,"deduplicated":false}))
}

fn append_delivery(
    state: &mut State,
    runtime_id: &str,
    recipient: &MembershipDestination,
    commit: &RetainedCommit<'_>,
) -> Result<String, (u16, Value)> {
    if state.membership_outbox.len() >= OUTBOX_LIMIT {
        let index = state
            .membership_outbox
            .iter()
            .position(|entry| entry.acknowledged)
            .ok_or_else(|| failure(429, "network_membership_outbox_full"))?;
        state.membership_outbox.remove(index);
    }
    let mut envelope = AgentNetworkCiphertextEnvelopeV1 {
        schema_version: AGENT_NETWORK_ENVELOPE_SCHEMA_V1.into(),
        protocol_version: "hol-agent-network/1".into(),
        network_id: commit.network_id.to_owned(),
        conversation_id: Some(agent_network_transport::MEMBERSHIP_CONVERSATION_ID.into()),
        message_id: String::new(),
        sender_key_id: state.device_key_id.clone(),
        recipient_key_id: recipient.recipient_key_id.clone(),
        epoch: commit.epoch,
        nonce: String::new(),
        ciphertext: commit.ciphertext.to_owned(),
        aad_sha256: String::new(),
        idempotency_key: String::new(),
        created_at: String::new(),
        expires_at: String::new(),
        signature: String::new(),
    };
    refresh_envelope(&mut envelope, commit.signer)?;
    let message_id = envelope.message_id.clone();
    state.membership_outbox.push(PendingMembership {
        runtime_id: runtime_id.to_owned(),
        recipient_uaid: recipient.recipient_uaid.clone(),
        envelope,
        acknowledged: false,
        last_attempt: None,
    });
    Ok(message_id)
}

fn read_receipt(raw: &[u8], message_id: &str) -> Result<DeliveryReceipt, (u16, Value)> {
    serde_json::from_slice(raw)
        .ok()
        .filter(|receipt: &DeliveryReceipt| {
            receipt.ciphertext
                && receipt.message_id == message_id
                && matches!(
                    receipt.state.as_str(),
                    "accepted" | "decrypted" | "displayed" | "acknowledged" | "expired"
                )
        })
        .ok_or_else(|| failure(502, "broker_membership_receipt_invalid"))
}

fn prepare_batch(home: &Path, grant: &PairedGrant) -> Vec<String> {
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let state = load(home);
    let mut oldest = std::collections::HashMap::new();
    for entry in state
        .membership_outbox
        .iter()
        .filter(|entry| !entry.acknowledged && entry.runtime_id == grant.runtime_id)
    {
        let key = (&entry.envelope.network_id, &entry.envelope.recipient_key_id);
        let first = oldest.entry(key).or_insert(entry);
        if entry.envelope.epoch < first.envelope.epoch {
            *first = entry;
        }
    }
    let mut entries: Vec<_> = oldest.into_values().collect();
    entries.sort_by_key(|entry| {
        (
            entry.last_attempt.as_deref(),
            entry.envelope.epoch,
            entry.envelope.message_id.as_str(),
        )
    });
    entries
        .into_iter()
        .take(FLUSH_LIMIT)
        .map(|entry| entry.envelope.message_id.clone())
        .collect()
}

pub(super) fn prepare_attempt(
    home: &Path,
    grant: &PairedGrant,
    message_id: &str,
) -> Result<Option<PendingMembership>, (u16, Value)> {
    let _lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let Some(index) = state.membership_outbox.iter().position(|entry| {
        !entry.acknowledged
            && entry.runtime_id == grant.runtime_id
            && entry.envelope.message_id == message_id
    }) else {
        return Ok(None);
    };
    let envelope = &state.membership_outbox[index].envelope;
    // Check before authorization so a final notice expiring during signature
    // verification cannot cross into the renewal path.
    let expired = !not_expired(&envelope.expires_at);
    let signer = match owner_for_peer(
        &state,
        &envelope.network_id,
        &envelope.recipient_key_id,
        Some(&state.membership_outbox[index]),
    ) {
        Ok(signer) => signer,
        Err((_, body)) if body["error"] == "network_membership_recipient_invalid" => {
            state.membership_outbox.remove(index);
            save(home, &state).map_err(|code| failure(500, code))?;
            return Ok(None);
        }
        Err(answer) => return Err(answer),
    };
    let entry = &mut state.membership_outbox[index];
    entry.last_attempt = Some(crate::agent_network_local::core::now());
    if expired {
        refresh_envelope(&mut entry.envelope, &signer)?;
    }
    let entry = entry.clone();
    save(home, &state).map_err(|code| failure(500, code))?;
    Ok(Some(entry))
}

pub(super) fn submit_retained_ciphertext(
    home: &Path,
    grant: &PairedGrant,
    recipient_uaid: &str,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> Result<String, (u16, Value)> {
    match retained_ciphertext_receipt(home, grant, envelope)? {
        Some(state) => Ok(state),
        None => send_retained_ciphertext(home, grant, recipient_uaid, envelope)
            .map(|receipt| receipt.unwrap_or_else(|| "expired".into())),
    }
}

pub(super) fn retained_ciphertext_receipt(
    home: &Path,
    grant: &PairedGrant,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> Result<Option<String>, (u16, Value)> {
    let message_id = &envelope.message_id;
    let token = &grant.token;
    let operation = if envelope.conversation_id.as_deref()
        == Some(agent_network_transport::CONTEXT_CONVERSATION_ID)
    {
        BrokerOperation::ContextReceipt { token, message_id }
    } else {
        BrokerOperation::MembershipReceipt { token, message_id }
    };
    match exchange(home, operation, &Value::Null) {
        Ok(raw) => Ok(Some(read_receipt(&raw, message_id)?.state)),
        Err((404, _)) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn send_retained_ciphertext(
    home: &Path,
    grant: &PairedGrant,
    recipient_uaid: &str,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> Result<Option<String>, (u16, Value)> {
    if !not_expired(&envelope.expires_at) {
        return Ok(None);
    }
    gate(home)?;
    let raw = exchange(
        home,
        BrokerOperation::SendCiphertext {
            token: &grant.token,
        },
        &json!({"recipient_uaid":recipient_uaid,"envelope":envelope}),
    )?;
    Ok(Some(read_receipt(&raw, &envelope.message_id)?.state))
}

fn flush(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    let grant = load_grant(home, body)?;
    let batch = prepare_batch(home, &grant);
    let mut completed = 0;
    for queued_id in batch {
        gate(home)?;
        let Some(entry) = prepare_attempt(home, &grant, &queued_id)? else {
            continue;
        };
        let message_id = &entry.envelope.message_id;
        let state =
            submit_retained_ciphertext(home, &grant, &entry.recipient_uaid, &entry.envelope)?;
        if state == "acknowledged" {
            let _lock = NETWORK_STATE_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut local = load(home);
            if let Some(stored) = local
                .membership_outbox
                .iter_mut()
                .find(|item| item.envelope.message_id == *message_id && !item.acknowledged)
            {
                stored.acknowledged = true;
                save(home, &local).map_err(|code| failure(500, code))?;
                completed += 1;
            }
        }
    }
    Ok(json!({"acknowledged":completed}))
}

pub(crate) fn broker_membership_queue(home: &Path, body: &Value) -> (u16, Value) {
    queue(home, body)
        .map(|body| (202, body))
        .unwrap_or_else(|error| error)
}

pub(crate) fn broker_membership_flush(home: &Path, body: &Value) -> (u16, Value) {
    flush(home, body)
        .map(|body| (200, body))
        .unwrap_or_else(|error| error)
}

pub(crate) fn broker_membership_configure(home: &Path, body: &Value) -> (u16, Value) {
    configure(home, body)
        .map(|body| (200, body))
        .unwrap_or_else(|error| error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewed_membership_envelope_keeps_the_commit_and_binds_new_delivery_identity() {
        let signer = super::super::super::core::invite_key_pair(&"0a".repeat(32)).unwrap();
        let mut envelope = AgentNetworkCiphertextEnvelopeV1 {
            schema_version: AGENT_NETWORK_ENVELOPE_SCHEMA_V1.into(),
            protocol_version: "hol-agent-network/1".into(),
            network_id: "network-test".into(),
            conversation_id: Some(agent_network_transport::MEMBERSHIP_CONVERSATION_ID.into()),
            message_id: String::new(),
            sender_key_id: "owner-test".into(),
            recipient_key_id: "member-test".into(),
            epoch: 2,
            nonce: String::new(),
            ciphertext: "AQIDBA".into(),
            aad_sha256: String::new(),
            idempotency_key: String::new(),
            created_at: String::new(),
            expires_at: String::new(),
            signature: String::new(),
        };
        refresh_envelope(&mut envelope, &signer).unwrap();
        let first_id = envelope.message_id.clone();
        refresh_envelope(&mut envelope, &signer).unwrap();
        assert!(is_uuid(&envelope.message_id));
        assert_ne!(envelope.message_id, first_id);
        assert_eq!(envelope.idempotency_key, envelope.message_id);
        assert_eq!(envelope.ciphertext, "AQIDBA");
        assert_eq!(envelope.epoch, 2);
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&envelope.signature)
            .unwrap();
        assert!(
            UnparsedPublicKey::new(&ED25519, signer.public_key().as_ref())
                .verify(&envelope_signing_bytes(&envelope), &signature)
                .is_ok()
        );
    }
}
