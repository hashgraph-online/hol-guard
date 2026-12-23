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

/// Validate the bounded freshness window before an envelope is admitted.
pub fn envelope_lifetime_valid(
    envelope: &AgentNetworkCiphertextEnvelopeV1,
    now: std::time::SystemTime,
) -> bool {
    fn parse(value: &str) -> Option<std::time::SystemTime> {
        let bytes = value.as_bytes();
        if bytes.len() != 20
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || bytes[10] != b'T'
            || bytes[13] != b':'
            || bytes[16] != b':'
            || bytes[19] != b'Z'
        {
            return None;
        }
        let digits = |start: usize, end: usize| value[start..end].parse::<u64>().ok();
        let year = digits(0, 4)?;
        let month = digits(5, 7)?;
        let day = digits(8, 10)?;
        let hour = digits(11, 13)?;
        let minute = digits(14, 16)?;
        let second = digits(17, 19)?;
        if !(1970..=9999).contains(&year)
            || !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || minute > 59
            || second > 60
        {
            return None;
        }
        let days_before_year = |y: u64| {
            let y = y - 1;
            365 * y + y / 4 - y / 100 + y / 400
        };
        let month_days = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let ordinal = month_days[(month - 1) as usize] + day - 1 + u64::from(leap && month > 2);
        let days = days_before_year(year) - days_before_year(1970) + ordinal;
        std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(
            days * 86_400 + hour * 3_600 + minute * 60 + second,
        ))
    }
    let Some(created) = parse(&envelope.created_at) else {
        return false;
    };
    let Some(expires) = parse(&envelope.expires_at) else {
        return false;
    };
    expires > now
        && created <= now + std::time::Duration::from_secs(300)
        && expires > created
        && expires
            .duration_since(created)
            .is_ok_and(|d| d <= std::time::Duration::from_secs(86_400))
}

pub(super) fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn base64url(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().enumerate().all(|(index, b)| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_')
                || (b == b'=' && index >= value.len().saturating_sub(2))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_plaintext_and_unknown_fields() {
        let value = serde_json::json!({"schema_version": AGENT_NETWORK_ENVELOPE_SCHEMA_V1, "protocol_version": AGENT_NETWORK_PROTOCOL_VERSION_V1, "network_id":"n-1", "conversation_id":null, "message_id":"m-1", "sender_key_id":"sender", "recipient_key_id":"recipient", "epoch":1, "nonce":"AAAAAAAAAAAAAAAA", "ciphertext":"AA==", "aad_sha256":"a".repeat(64), "idempotency_key":"message-1", "created_at":"now", "expires_at":"later", "signature":"AAAAAAAAAAAAAAAA", "plaintext":"secret"});
        assert!(serde_json::from_value::<AgentNetworkCiphertextEnvelopeV1>(value).is_err());
    }

    #[test]
    fn lifetime_rejects_non_rfc3339_values() {
        let envelope = AgentNetworkCiphertextEnvelopeV1 {
            schema_version: AGENT_NETWORK_ENVELOPE_SCHEMA_V1.into(),
            protocol_version: AGENT_NETWORK_PROTOCOL_VERSION_V1.into(),
            network_id: "network-1".into(),
            conversation_id: None,
            message_id: "message-1".into(),
            sender_key_id: "sender".into(),
            recipient_key_id: "recipient".into(),
            epoch: 1,
            nonce: "A".repeat(16),
            ciphertext: "AA==".into(),
            aad_sha256: "a".repeat(64),
            idempotency_key: "message-1".into(),
            created_at: "now".into(),
            expires_at: "later".into(),
            signature: "A".repeat(16),
        };
        assert!(!envelope_lifetime_valid(
            &envelope,
            std::time::SystemTime::now()
        ));
    }
}
