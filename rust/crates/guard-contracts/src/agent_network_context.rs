use serde::{Deserialize, Serialize};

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

impl AgentNetworkContextPackageV1 {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != AGENT_NETWORK_CONTEXT_PACKAGE_SCHEMA_V1
            || self.package_id.is_empty()
            || self.source_digest.len() != 64
            || self.ciphertext.is_empty()
            || self.provenance_signature.is_empty()
            || self.disclosure_class.is_empty()
        {
            return Err("invalid_network_context_package");
        }
        Ok(())
    }
}
