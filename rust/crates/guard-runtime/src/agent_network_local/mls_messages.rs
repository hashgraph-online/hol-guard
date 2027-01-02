//! Alpha MLS application message preparation and receipt.
use super::*;
use crate::agent_network_mls::decrypt;

pub(crate) fn encrypt(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    // Only the invitation and inbox paths may author peer protocol documents.
    if matches!(
        body["context_documents"]["disclosure_class"].as_str(),
        Some("cluster-peer-v1" | "peer-question-v1" | "peer-answer-v1" | "peer-review-v1")
    ) {
        return (403, json!({"error":"network_peer_permission_required"}));
    }
    encrypt_enabled(home, body)
}

pub(in crate::agent_network_local) fn encrypt_peer(home: &Path, body: &Value) -> (u16, Value) {
    if let Err(answer) = gate(home) {
        return answer;
    }
    encrypt_enabled(home, body)
}

enum EncryptionInput {
    Payload(Zeroizing<Vec<u8>>),
    OpaqueContext(guard_contracts::AgentNetworkContextDeliveryV1),
    ContextDocuments(super::super::context_documents::ContextDocumentDraft),
}

fn encryption_input(body: &Value) -> Result<EncryptionInput, (u16, Value)> {
    let invalid = || (400, json!({"error":"validation_failed"}));
    if let Some(input) = body.get("context_documents") {
        if body.as_object().is_none_or(|fields| fields.len() != 2) {
            return Err(invalid());
        }
        let draft = serde_json::from_value(input.clone()).map_err(|_| invalid())?;
        return Ok(EncryptionInput::ContextDocuments(draft));
    }
    if let Some(input) = body.get("context") {
        if body.as_object().is_none_or(|fields| fields.len() != 2) {
            return Err(invalid());
        }
        let delivery: guard_contracts::AgentNetworkContextDeliveryV1 =
            serde_json::from_value(input.clone()).map_err(|_| invalid())?;
        if delivery.content_key.is_some()
            || matches!(
                delivery.package.disclosure_class.as_str(),
                "work-request-v1" | "peer-review-v1"
            )
            || super::super::agents::private_peer(&delivery.package)
            || delivery.package.validate().is_err()
            || !super::super::context::context_is_current(&delivery.package, chrono::Utc::now())
        {
            return Err((400, json!({"error":"network_context_package_invalid"})));
        }
        return Ok(EncryptionInput::OpaqueContext(delivery));
    }
    decode(body.get("plaintext"), 64 * 1024)
        .map(|bytes| EncryptionInput::Payload(Zeroizing::new(bytes)))
        .ok_or_else(|| (400, json!({"error":"network_mls_plaintext_invalid"})))
}

pub(super) fn encrypt_enabled(home: &Path, body: &Value) -> (u16, Value) {
    let Some(network_id) = bounded_ascii(body.get("network_id"), 128) else {
        return (400, json!({"error":"validation_failed"}));
    };
    let input = match encryption_input(body) {
        Ok(input) => input,
        Err(answer) => return answer,
    };
    // Refresh only explicit sender selections, before locking the MLS journal.
    let mut sender = None;
    if let EncryptionInput::ContextDocuments(draft) = &input {
        if let Some(selection) = &draft.sender {
            sender = match selection.resolve(home, &network_id) {
                Ok(snapshot) => Some(snapshot),
                Err(answer) => return answer,
            };
            if let Err(answer) = gate(home) {
                return answer;
            }
        }
    }
    let _state_lock = NETWORK_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = load(home);
    let mut group = match restore_group(&state, &network_id) {
        Ok(group) => group,
        Err(answer) => return answer,
    };
    let epoch = group.current_epoch();
    if let EncryptionInput::ContextDocuments(draft) = &input {
        if !draft.authorized_introduction(&state, &network_id, &group) {
            return (403, json!({"error":"network_peer_permission_invalid"}));
        }
    }
    let Some(window) = state
        .mls_send_windows
        .get_mut(&network_id)
        .filter(|window| window.epoch == epoch && window.prepared < APPLICATION_SENDS_PER_EPOCH)
    else {
        return (
            409,
            json!({"error":"network_mls_epoch_update_required","mls_epoch":epoch}),
        );
    };
    let expiry = match &input {
        EncryptionInput::Payload(_) => None,
        EncryptionInput::OpaqueContext(delivery) => Some(delivery.package.expires_at.clone()),
        EncryptionInput::ContextDocuments(draft) => {
            let Some(expiry) = draft.relay_expiry(epoch) else {
                return (400, json!({"error":"network_context_package_invalid"}));
            };
            Some(expiry.to_owned())
        }
    };
    let recipient = match &input {
        EncryptionInput::Payload(_) => None,
        EncryptionInput::OpaqueContext(delivery) => Some(delivery.recipient_key_id.as_str()),
        EncryptionInput::ContextDocuments(draft) => Some(draft.recipient_key_id.as_str()),
    };
    if recipient.is_some_and(|id| !group.contains_peer(id.as_bytes())) {
        return (
            403,
            json!({"error":"network_context_recipient_unavailable"}),
        );
    }
    let recipient = recipient.map(str::to_owned);
    let plaintext = match input {
        EncryptionInput::Payload(bytes) => bytes,
        EncryptionInput::OpaqueContext(delivery) => match serde_json::to_vec(&delivery) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(_) => return (400, json!({"error":"network_context_package_invalid"})),
        },
        EncryptionInput::ContextDocuments(draft) => {
            let mut delivery = match super::super::context_documents::prepare(
                &network_id,
                draft,
                &group,
                sender,
            ) {
                Ok(delivery) => delivery,
                Err(error) => return (400, json!({"error":error})),
            };
            let serialized = serde_json::to_vec(&delivery);
            delivery.content_key.zeroize();
            match serialized {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(_) => return (400, json!({"error":"network_context_package_invalid"})),
            }
        }
    };
    if recipient.is_some()
        && plaintext.len() > guard_contracts::AGENT_NETWORK_MAX_RELAY_CONTEXT_BYTES
    {
        return (
            400,
            json!({"error":"network_context_ciphertext_too_large",
            "max_context_bytes":guard_contracts::AGENT_NETWORK_MAX_RELAY_CONTEXT_BYTES}),
        );
    }
    let Ok(ciphertext) = group.encrypt(&plaintext) else {
        return (409, json!({"error":"network_mls_encrypt_failed"}));
    };
    window.prepared += 1;
    let mls_epoch = group.current_epoch();
    let response = if let Some(recipient) = recipient {
        let envelope = match super::super::context::prepare_context_envelope(
            &network_id,
            &state.device_key_id,
            recipient,
            &group,
            &ciphertext,
            expiry.as_deref(),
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
    decrypt_enabled(home, body)
}

pub(super) fn decrypt_enabled(home: &Path, body: &Value) -> (u16, Value) {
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
    let plaintext = Zeroizing::new(plaintext);
    // Context deliveries belong to quarantine. Never return their content key
    // or persist a receive snapshot that would prevent subsequent review.
    if let Ok(mut delivery) =
        serde_json::from_slice::<guard_contracts::AgentNetworkContextDeliveryV1>(&plaintext)
    {
        delivery.content_key.zeroize();
        return (403, json!({"error":"network_mls_decrypt_failed"}));
    }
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
