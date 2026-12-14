use serde::{Deserialize, Serialize};

/// Maximum serialized context delivery before MLS framing and authentication.
pub const AGENT_NETWORK_MAX_RELAY_CONTEXT_BYTES: usize = 60 * 1024;

pub const AGENT_NETWORK_CONTEXT_PACKAGE_SCHEMA_V1: &str = "guard-agent-network-context-package/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNetworkContextPackageV1 {
    pub schema_version: String,
    pub package_id: String,
    pub source_digest: String,
    pub revision: u64,
    pub disclosure_class: String,
    pub expires_at: String,
    pub ciphertext: String,
    pub provenance_signature: String,
}

/// MLS application data for sharing a context proposal with one device.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNetworkContextDeliveryV1 {
    pub recipient_key_id: String,
    pub package: AgentNetworkContextPackageV1,
    /// A per-package content key conveyed only inside authenticated MLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_key: Option<String>,
}

impl std::fmt::Debug for AgentNetworkContextDeliveryV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgentNetworkContextDeliveryV1")
            .field("recipient_key_id", &self.recipient_key_id)
            .field("package_id", &self.package.package_id)
            .finish_non_exhaustive()
    }
}

impl AgentNetworkContextPackageV1 {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != AGENT_NETWORK_CONTEXT_PACKAGE_SCHEMA_V1
            || !bounded_token(&self.package_id, 128)
            || !lower_hex(&self.source_digest, 64)
            || !bounded_token(&self.disclosure_class, 64)
            || !bounded_timestamp(&self.expires_at)
            || !bounded_base64url(&self.ciphertext, 96 * 1024)
            || !bounded_base64url(&self.provenance_signature, 4096)
        {
            return Err("invalid_network_context_package");
        }
        Ok(())
    }
}

fn bounded_token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'_' | b'-'))
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn bounded_timestamp(value: &str) -> bool {
    value.len() <= 64
        && value.is_ascii()
        && value.contains('T')
        && value.ends_with('Z')
        && value.bytes().all(|byte| {
            byte.is_ascii_digit() || matches!(byte, b'-' | b':' | b'.' | b'+' | b'T' | b'Z')
        })
}

fn bounded_base64url(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'='))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package() -> AgentNetworkContextPackageV1 {
        AgentNetworkContextPackageV1 {
            schema_version: AGENT_NETWORK_CONTEXT_PACKAGE_SCHEMA_V1.into(),
            package_id: "package-1".into(),
            source_digest: "a".repeat(64),
            revision: 1,
            disclosure_class: "summary".into(),
            expires_at: "2099-01-01T00:00:00Z".into(),
            ciphertext: "b3BhcXVl".into(),
            provenance_signature: "c2lnbmF0dXJl".into(),
        }
    }

    #[test]
    fn rejects_unbounded_or_malformed_context_metadata() {
        assert!(package().validate().is_ok());
        let mut invalid = package();
        invalid.source_digest = "A".repeat(64);
        assert_eq!(invalid.validate(), Err("invalid_network_context_package"));
        let mut expired = package();
        expired.expires_at = "not-a-timestamp".into();
        assert_eq!(expired.validate(), Err("invalid_network_context_package"));
    }
}
