use crate::agent_network_envelope::lower_hex;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};

pub const AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V1: &str = "network-alpha-capability/v1";
pub const AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V2: &str = "network-alpha-capability/v2";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNetworkAlphaCapability {
    pub schema_version: String,
    pub build_identity: String,
    pub package_version: String,
    pub release_channel: String,
    pub artifact_reference: String,
    #[serde(
        default,
        deserialize_with = "non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub runtime_public_key: Option<String>,
    #[serde(
        default,
        deserialize_with = "non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub device_proof_thumbprint: Option<String>,
    pub protocol_version: String,
    pub issued_at: String,
    pub expires_at: String,
    pub revocation_reference: String,
    pub signing_key_id: String,
    pub signature: String,
}

fn non_null_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

fn release_identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

impl AgentNetworkAlphaCapability {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.release_channel != "alpha" || !is_canonical_alpha_version(&self.package_version) {
            return Err("alpha_release_required");
        }
        let (binding, error) = match (
            self.schema_version.as_str(),
            &self.runtime_public_key,
            &self.device_proof_thumbprint,
        ) {
            (AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V1, Some(key), None) => {
                (key, "invalid_runtime_public_key")
            }
            (AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V2, None, Some(thumbprint)) => {
                (thumbprint, "invalid_device_proof_thumbprint")
            }
            _ => return Err("invalid_capability_binding"),
        };
        if self.protocol_version != crate::AGENT_NETWORK_PROTOCOL_VERSION_V1 {
            return Err("invalid_protocol_version");
        }
        for value in [&self.package_version, &self.issued_at, &self.expires_at] {
            if value.is_empty() || value.len() > 512 || !value.is_ascii() {
                return Err("invalid_capability_field");
            }
        }
        if !lower_hex(&self.build_identity, 40) || !release_identifier(&self.signing_key_id) {
            return Err("invalid_capability_field");
        }
        if !release_identifier(&self.revocation_reference) {
            return Err("invalid_revocation_reference");
        }
        if !self
            .artifact_reference
            .strip_prefix("sha256:")
            .is_some_and(|digest| lower_hex(digest, 64))
        {
            return Err("invalid_artifact_reference");
        }
        if URL_SAFE_NO_PAD.decode_slice(&self.signature, &mut [0; 64]) != Ok(64) {
            return Err("invalid_capability_signature");
        }
        if URL_SAFE_NO_PAD.decode_slice(binding, &mut [0; 32]) != Ok(32) {
            return Err(error);
        }
        Ok(())
    }
}

pub fn is_canonical_alpha_version(version: &str) -> bool {
    fn number(value: &str) -> bool {
        !value.is_empty()
            && value.bytes().all(|b| b.is_ascii_digit())
            && (value == "0" || !value.starts_with('0'))
    }
    let Some((release, alpha)) = version.split_once('a') else {
        return false;
    };
    let parts: Vec<_> = release.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| number(part)) && number(alpha) && alpha != "0"
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_alpha_only() {
        assert!(is_canonical_alpha_version("3.61.0a1"));
        for version in [
            "3.61.0",
            "3.61.0rc1",
            "3.61.0a0",
            "3.61.0a01",
            "3.61.0.dev1",
        ] {
            assert!(!is_canonical_alpha_version(version));
        }
    }

    #[test]
    fn requires_artifact_digest_and_revocation_identifier() {
        let mut capability = AgentNetworkAlphaCapability {
            schema_version: AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V1.into(),
            build_identity: "b".repeat(40),
            package_version: "3.61.0a1".into(),
            release_channel: "alpha".into(),
            artifact_reference: format!("sha256:{}", "a".repeat(64)),
            runtime_public_key: Some("A".repeat(43)),
            device_proof_thumbprint: None,
            protocol_version: "hol-agent-network/1".into(),
            issued_at: "2026-11-29T00:00:00Z".into(),
            expires_at: "2026-11-29T01:00:00Z".into(),
            revocation_reference: "alpha:release_1.0-2".into(),
            signing_key_id: "release-key".into(),
            signature: "A".repeat(86),
        };
        assert!(capability.validate().is_ok());
        for (field, invalid) in [
            ("build_identity", "b".repeat(39)),
            ("build_identity", "B".repeat(40)),
            ("signing_key_id", "key,other".into()),
            ("signing_key_id", "x".repeat(129)),
            ("runtime_public_key", format!("{}=", "A".repeat(43))),
            ("runtime_public_key", format!("{}B", "A".repeat(42))),
            ("signature", "A".repeat(85)),
            ("signature", format!("{}B", "A".repeat(85))),
            ("signature", "/".repeat(86)),
        ] {
            let mut wire = serde_json::to_value(&capability).unwrap();
            wire[field] = invalid.into();
            let parsed: AgentNetworkAlphaCapability = serde_json::from_value(wire).unwrap();
            assert!(parsed.validate().is_err(), "accepted invalid {field}");
        }
        let mut unsupported = capability.clone();
        unsupported.protocol_version = "hol-agent-network/2".into();
        assert_eq!(unsupported.validate(), Err("invalid_protocol_version"));
        let mut wire = serde_json::to_value(&capability).unwrap();
        wire["revocation_reference"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<AgentNetworkAlphaCapability>(wire.clone()).is_err());
        wire.as_object_mut().unwrap().remove("revocation_reference");
        assert!(serde_json::from_value::<AgentNetworkAlphaCapability>(wire).is_err());
        for reference in ["", " alpha", "alpha,other", "alpha\n", &"a".repeat(129)] {
            let mut invalid = capability.clone();
            invalid.revocation_reference = reference.into();
            assert_eq!(invalid.validate(), Err("invalid_revocation_reference"));
        }
        capability.artifact_reference = "artifact:alpha".into();
        assert_eq!(capability.validate(), Err("invalid_artifact_reference"));
    }
}
