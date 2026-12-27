use serde::{Deserialize, Serialize};

pub const AGENT_NETWORK_HOOK_SCHEMA_V1: &str = "guard-agent-network-hook/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNetworkApprovalBindingV1 {
    pub schema_version: String,
    pub network_id: String,
    pub recipient_key_id: String,
    pub capability_digest: String,
    pub content_class: String,
    pub policy_generation: u64,
    pub effect_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", content = "binding", deny_unknown_fields)]
pub enum AgentNetworkHookEffectV1 {
    Prepare(AgentNetworkApprovalBindingV1),
    Submit(AgentNetworkApprovalBindingV1),
    Receive(AgentNetworkApprovalBindingV1),
    ContextProposal(AgentNetworkApprovalBindingV1),
    Delegation(AgentNetworkApprovalBindingV1),
    Execute(AgentNetworkApprovalBindingV1),
}

impl AgentNetworkApprovalBindingV1 {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != AGENT_NETWORK_HOOK_SCHEMA_V1
            || self.network_id.is_empty()
            || self.recipient_key_id.is_empty()
            || self.capability_digest.len() != 64
            || self.effect_digest.len() != 64
            || self.content_class.is_empty()
        {
            return Err("invalid_network_hook_binding");
        }
        if !self
            .capability_digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
            || !self.effect_digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid_network_hook_digest");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binding_has_no_content_slot() {
        let value = serde_json::json!({"effect":"Submit","binding":{"schema_version":AGENT_NETWORK_HOOK_SCHEMA_V1,"network_id":"n","recipient_key_id":"r","capability_digest":"a".repeat(64),"content_class":"text","policy_generation":1,"effect_digest":"b".repeat(64)},"plaintext":"secret"});
        assert!(serde_json::from_value::<AgentNetworkHookEffectV1>(value).is_err());
    }
}
