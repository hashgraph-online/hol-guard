//! Accessors for services owned by one resident policy store.
use super::PolicySnapshotStore;

impl PolicySnapshotStore {
    #[cfg(feature = "agent_network_mls")]
    pub(crate) fn network_dispatch_generation(&self) -> Result<u64, &'static str> {
        let now = super::now_ms().map_err(|_| "network_policy_unavailable")?;
        let state = self
            .state
            .lock()
            .map_err(|_| "network_policy_unavailable")?;
        let snapshot = state
            .snapshot
            .as_ref()
            .ok_or("network_policy_unavailable")?;
        if snapshot.expires_at_ms <= now
            || !super::policy_store_authority::authority_unchanged_fenced(self)
        {
            return Err("network_policy_stale");
        }
        Ok(snapshot.generation)
    }

    pub(crate) fn swarm(&self) -> &crate::swarm_op::ResidentSwarm {
        &self.swarm
    }

    pub(crate) fn context_assistance(&self) -> &crate::context_assistance_service::Service {
        &self.context_assistance
    }
    /// Evidence of direct hook answers, waiting for the daemon to drain it.
    pub(crate) fn direct_evidence(&self) -> &crate::hook_direct_evidence::DirectEvidenceQueue {
        &self.direct_evidence
    }

    /// Relayed forwards' evidence, waiting for the relay to commit it.
    pub(crate) fn mcp_relay_pending(&self) -> &crate::mcp_relay_pending::PendingRelayEvidence {
        &self.mcp_relay_pending
    }

    /// Relayed decisions' saved-approval claims, waiting for the relay.
    pub(crate) fn mcp_relay_claims(
        &self,
    ) -> &crate::mcp_relay_claims::HeldClaims<crate::mcp_relay_decide::HeldClaim> {
        &self.mcp_relay_claims
    }

    /// The MCP servers whose relay sessions run under the proxy.
    pub(crate) fn mcp_relay_servers(&self) -> &crate::mcp_relay_servers::RelayServers {
        &self.mcp_relay_servers
    }
}
