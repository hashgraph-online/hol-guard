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
    #[serde(default)]
    owner_questions: bool,
    recipient_key_id: String,
    recipient_uaid: String,
}

impl MembershipRouting {
    pub(super) fn uses_runtime(&self, runtime_id: &str) -> bool {
        self.runtime_id == runtime_id
    }

    pub(in crate::agent_network_local) fn context_recipients(&self) -> Vec<Value> {
        self.recipients.iter().map(|recipient| {
            json!({"key_id":recipient.recipient_key_id,"uaid":recipient.recipient_uaid,"owner_questions":recipient.owner_questions})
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
    invite_deadline: Option<&'a str>,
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
pub(super) struct DeliveryReceipt {
    message_id: String,
    pub(super) state: String,
    ciphertext: bool,
    pub(super) peer_signature: Option<String>,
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
        && !pending
            .is_some_and(|entry| pending_removal(network, entry, &state.membership_outbox, &signer))
    {
        return Err(failure(403, "network_membership_recipient_invalid"));
    }
    Ok(signer)
}

fn refresh_envelope(
    envelope: &mut AgentNetworkCiphertextEnvelopeV1,
    signer: &Ed25519KeyPair,
) -> Result<(), (u16, Value)> {
    // Epoch zero carries the initial Welcome. Its deadline cannot be renewed.
    let deadline = (envelope.epoch == 0).then(|| envelope.expires_at.clone());
    crate::agent_network_local::delivery::stamp_envelope(envelope, deadline.as_deref())?;
    envelope.signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(signer.sign(&envelope_signing_bytes(envelope)).as_ref());
    envelope
        .validate()
        .map_err(|_| failure(400, "network_membership_envelope_invalid"))
}

pub(in crate::agent_network_local) mod direct_invite;
mod messaging;
pub(super) mod routing;
pub(crate) use messaging::setup_messaging;
pub(in crate::agent_network_local) use routing::{
    attach_invited_peer, queue_configured_membership, valid_recipient_uaid,
};
use routing::{configure, pending_removal};

pub(super) fn valid_peer_address(grant: &PairedGrant, uaid: &str) -> bool {
    valid_recipient_uaid(uaid) && grant.relay_uaid.as_deref() != Some(uaid)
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
    if !valid_peer_address(&grant, &uaid) {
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
        owner_questions: false,
        recipient_key_id: peer,
        recipient_uaid: uaid,
    };
    let commit = RetainedCommit {
        invite_deadline: None,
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
        expires_at: commit.invite_deadline.unwrap_or_default().to_owned(),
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

pub(super) fn read_receipt(raw: &[u8], message_id: &str) -> Result<DeliveryReceipt, (u16, Value)> {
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
    if expired && envelope.epoch == 0 {
        state.membership_outbox.remove(index);
        save(home, &state).map_err(|code| failure(500, code))?;
        return Ok(None);
    }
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

pub(super) fn membership_acknowledged(
    home: &Path,
    grant: &PairedGrant,
    recipient_uaid: &str,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
    receipt: Option<DeliveryReceipt>,
) -> Result<bool, (u16, Value)> {
    match receipt {
        Some(receipt) => Ok(receipt.state == "acknowledged"),
        // Keep a legacy self-route pending without interrupting other peers.
        None if !valid_peer_address(grant, recipient_uaid) => Ok(false),
        None => send_retained_ciphertext(home, grant, recipient_uaid, envelope)
            .map(|state| state.as_deref() == Some("acknowledged")),
    }
}

pub(super) fn retained_ciphertext_receipt(
    home: &Path,
    grant: &PairedGrant,
    envelope: &AgentNetworkCiphertextEnvelopeV1,
) -> Result<Option<DeliveryReceipt>, (u16, Value)> {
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
        Ok(raw) => Ok(Some(read_receipt(&raw, message_id)?)),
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
    // Older queues can predate the check at route configuration.
    if !valid_peer_address(grant, recipient_uaid) {
        return Err(failure(409, "network_membership_route_invalid"));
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
        let receipt = retained_ciphertext_receipt(home, &grant, &entry.envelope)?;
        if membership_acknowledged(
            home,
            &grant,
            &entry.recipient_uaid,
            &entry.envelope,
            receipt,
        )? {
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
