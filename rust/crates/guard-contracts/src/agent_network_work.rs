use serde::{Deserialize, Serialize};

pub const AGENT_NETWORK_WORK_SCHEMA_V1: &str = "guard-agent-network-work/v1";
// Keep budgets exact when requests are displayed or sent by JavaScript clients.
const MAX_EXACT_JSON_INTEGER: u64 = 9_007_199_254_740_991;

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
            || self.work_id.len() > 256
            || !self
                .work_id
                .bytes()
                .all(|byte| byte.is_ascii() && !byte.is_ascii_control())
            || !is_work_digest(&self.capability_pack_digest)
            || !is_work_digest(&self.cancellation_digest)
            || !(1..=MAX_EXACT_JSON_INTEGER).contains(&self.budget_units)
            || self.deadline_at.is_empty()
            || self.deadline_at.len() > 64
        {
            return Err("invalid_network_work_request");
        }
        Ok(())
    }
}

fn is_work_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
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
        for invalid in [
            AgentNetworkWorkRequestV1 {
                mode: "unbounded".into(),
                ..request.clone()
            },
            AgentNetworkWorkRequestV1 {
                budget_units: MAX_EXACT_JSON_INTEGER + 1,
                ..request.clone()
            },
            AgentNetworkWorkRequestV1 {
                work_id: "x".repeat(257),
                ..request.clone()
            },
            AgentNetworkWorkRequestV1 {
                capability_pack_digest: "x".repeat(64),
                ..request.clone()
            },
            AgentNetworkWorkRequestV1 {
                cancellation_digest: "x".repeat(64),
                ..request
            },
        ] {
            assert!(invalid.validate().is_err());
        }
    }
}
