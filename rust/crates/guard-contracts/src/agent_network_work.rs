use serde::{Deserialize, Serialize};

pub const AGENT_NETWORK_WORK_SCHEMA_V1: &str = "guard-agent-network-work/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNetworkWorkRequestV1 {
    pub schema_version: String,
    pub work_id: String,
    pub mode: String,
    pub capability_pack_digest: String,
    pub budget_units: u64,
    pub deadline_at: String,
    pub cancellation_digest: String,
}

impl AgentNetworkWorkRequestV1 {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != AGENT_NETWORK_WORK_SCHEMA_V1
            || !matches!(self.mode.as_str(), "plan" | "run")
            || self.work_id.is_empty()
            || self.capability_pack_digest.len() != 64
            || self.cancellation_digest.len() != 64
            || self.budget_units == 0
            || self.deadline_at.is_empty()
        {
            return Err("invalid_network_work_request");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bounded_plan_and_run_modes_validate() {
        let request = AgentNetworkWorkRequestV1 {
            schema_version: AGENT_NETWORK_WORK_SCHEMA_V1.into(),
            work_id: "work-1".into(),
            mode: "plan".into(),
            capability_pack_digest: "a".repeat(64),
            budget_units: 10,
            deadline_at: "2099-01-01T00:00:00Z".into(),
            cancellation_digest: "b".repeat(64),
        };
        assert!(request.validate().is_ok());
        assert!(AgentNetworkWorkRequestV1 {
            mode: "unbounded".into(),
            ..request
        }
        .validate()
        .is_err());
    }
}
