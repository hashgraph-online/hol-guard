use serde::{Deserialize, Serialize};

pub const AGENT_NETWORK_ENVELOPE_SCHEMA_V1: &str = "hol-agent-network-envelope/v1";
pub const AGENT_NETWORK_PROTOCOL_VERSION_V1: &str = "hol-agent-network/1";
pub const AGENT_NETWORK_MAX_CIPHERTEXT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNetworkCiphertextEnvelopeV1 {
    pub schema_version: String,
    pub protocol_version: String,
    pub network_id: String,
    pub conversation_id: Option<String>,
    pub message_id: String,
    pub sender_key_id: String,
    pub recipient_key_id: String,
    pub epoch: u64,
    pub nonce: String,
    pub ciphertext: String,
    pub aad_sha256: String,
    pub idempotency_key: String,
    pub created_at: String,
    pub expires_at: String,
    pub signature: String,
}

impl AgentNetworkCiphertextEnvelopeV1 {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != AGENT_NETWORK_ENVELOPE_SCHEMA_V1
            || self.protocol_version != AGENT_NETWORK_PROTOCOL_VERSION_V1
        {
            return Err("invalid_schema");
        }
        for value in [
            &self.network_id,
            &self.message_id,
            &self.sender_key_id,
            &self.recipient_key_id,
            &self.created_at,
            &self.expires_at,
        ] {
            if value.is_empty() || value.len() > 512 || !value.is_ascii() {
                return Err("invalid_field");
            }
        }
        if !self
            .idempotency_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            || self.idempotency_key.len() > 200
        {
            return Err("invalid_idempotency");
        }
        if !lower_hex(&self.aad_sha256, 64) {
            return Err("invalid_aad");
        }
        if !base64url(&self.nonce) || !(16..=64).contains(&self.nonce.len()) {
            return Err("invalid_nonce");
        }
        if !base64url(&self.ciphertext)
            || self.ciphertext.len() > AGENT_NETWORK_MAX_CIPHERTEXT_BYTES * 4 / 3 + 4
        {
            return Err("invalid_ciphertext");
        }
        if !base64url(&self.signature) || !(16..=2048).contains(&self.signature.len()) {
            return Err("invalid_signature");
        }
        Ok(())
    }
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn base64url(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_plaintext_and_unknown_fields() {
        let value = serde_json::json!({"schema_version": AGENT_NETWORK_ENVELOPE_SCHEMA_V1, "protocol_version": AGENT_NETWORK_PROTOCOL_VERSION_V1, "network_id":"n-1", "conversation_id":null, "message_id":"m-1", "sender_key_id":"sender", "recipient_key_id":"recipient", "epoch":1, "nonce":"AAAAAAAAAAAAAAAA", "ciphertext":"AA==", "aad_sha256":"a".repeat(64), "idempotency_key":"message-1", "created_at":"now", "expires_at":"later", "signature":"AAAAAAAAAAAAAAAA", "plaintext":"secret"});
        assert!(serde_json::from_value::<AgentNetworkCiphertextEnvelopeV1>(value).is_err());
    }
}
