use serde::{Deserialize, Serialize};

pub const AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V1: &str = "network-alpha-capability/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNetworkAlphaCapabilityV1 {
    pub schema_version: String,
    pub build_identity: String,
    pub package_version: String,
    pub release_channel: String,
    pub artifact_reference: String,
    pub runtime_public_key: String,
    pub protocol_version: String,
    pub issued_at: String,
    pub expires_at: String,
    pub revocation_reference: String,
    pub signing_key_id: String,
    pub signature: String,
}

impl AgentNetworkAlphaCapabilityV1 {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V1
            || self.release_channel != "alpha"
            || !is_canonical_alpha_version(&self.package_version)
        {
            return Err("alpha_release_required");
        }
        if self.protocol_version != crate::AGENT_NETWORK_PROTOCOL_VERSION_V1 {
            return Err("invalid_protocol_version");
        }
        for value in [
            &self.build_identity,
            &self.package_version,
            &self.release_channel,
            &self.artifact_reference,
            &self.runtime_public_key,
            &self.issued_at,
            &self.expires_at,
            &self.signing_key_id,
            &self.signature,
        ] {
            if value.is_empty() || value.len() > 512 || !value.is_ascii() {
                return Err("invalid_capability_field");
            }
        }
        if !(1..=128).contains(&self.revocation_reference.len())
            || !self.revocation_reference.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')
            })
        {
            return Err("invalid_revocation_reference");
        }
        if !self.artifact_reference.starts_with("sha256:")
            || self.artifact_reference.len() != 71
            || !self.artifact_reference[7..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid_artifact_reference");
        }
        if self.signature.len() < 64 || self.signature.len() > 256 {
            return Err("invalid_capability_signature");
        }
        if !(43..=44).contains(&self.runtime_public_key.len())
            || !self
                .runtime_public_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'='))
        {
            return Err("invalid_runtime_public_key");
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
        let mut capability = AgentNetworkAlphaCapabilityV1 {
            schema_version: AGENT_NETWORK_ALPHA_CAPABILITY_SCHEMA_V1.into(),
            build_identity: "build".into(),
            package_version: "3.61.0a1".into(),
            release_channel: "alpha".into(),
            artifact_reference: format!("sha256:{}", "a".repeat(64)),
            runtime_public_key: "A".repeat(43),
            protocol_version: "hol-agent-network/1".into(),
            issued_at: "2026-11-29T00:00:00Z".into(),
            expires_at: "2026-11-29T01:00:00Z".into(),
            revocation_reference: "alpha:release_1.0-2".into(),
            signing_key_id: "release-key".into(),
            signature: "A".repeat(86),
        };
        assert!(capability.validate().is_ok());
        let mut unsupported = capability.clone();
        unsupported.protocol_version = "hol-agent-network/2".into();
        assert_eq!(unsupported.validate(), Err("invalid_protocol_version"));
        let mut wire = serde_json::to_value(&capability).unwrap();
        wire["revocation_reference"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<AgentNetworkAlphaCapabilityV1>(wire.clone()).is_err());
        wire.as_object_mut().unwrap().remove("revocation_reference");
        assert!(serde_json::from_value::<AgentNetworkAlphaCapabilityV1>(wire).is_err());
        for reference in ["", " alpha", "alpha,other", "alpha\n", &"a".repeat(129)] {
            let mut invalid = capability.clone();
            invalid.revocation_reference = reference.into();
            assert_eq!(invalid.validate(), Err("invalid_revocation_reference"));
        }
        capability.artifact_reference = "artifact:alpha".into();
        assert_eq!(capability.validate(), Err("invalid_artifact_reference"));
    }
}
