//! Accessors for services owned by one resident policy store.
use super::PolicySnapshotStore;

// A command control refresh can advance the write counter without changing
// any rules. Compare the authenticated policies outside the store lock. Never
// bridge missing publications, a key rotation, or an intervening policy edit.
#[cfg(feature = "agent_network_mls")]
pub(super) fn same_delivery_policy(
    previous: &super::PolicySnapshotV3,
    next: &super::PolicySnapshotV3,
) -> bool {
    if previous.generation.checked_add(1) != Some(next.generation) {
        return false;
    }
    if previous.policy_digest == next.policy_digest {
        return true;
    }
    let Some(old) = previous
        .command_extensions
        .as_ref()
        .and_then(|b| b.authority.as_ref())
    else {
        return false;
    };
    let mut candidate = next.clone();
    let Some(new) = candidate
        .command_extensions
        .as_mut()
        .and_then(|b| b.authority.as_mut())
    else {
        return false;
    };
    if old.mutation_revision.checked_add(1) != Some(new.mutation_revision) {
        return false;
    }
    new.mutation_revision = old.mutation_revision;
    guard_policy_snapshot::policy_digest(&candidate).is_ok_and(|d| d == previous.policy_digest)
}

impl PolicySnapshotStore {
    #[cfg(feature = "agent_network_mls")]
    pub(crate) fn network_dispatch_generation(&self) -> Result<u64, &'static str> {
        self.network_generations().map(|(execution, _)| execution)
    }

    #[cfg(feature = "agent_network_mls")]
    pub(crate) fn context_delivery_generation(&self, approved: u64) -> Result<u64, &'static str> {
        // New approvals always record the actual generation, including after a
        // refresh. Only honor an older one if we observed every equivalent
        // publication since approval. Otherwise dispatch compares against the
        // live generation and records a stale approval through its usual path.
        let (current, first) = self.network_generations()?;
        if (first..current).contains(&approved) {
            return Ok(approved);
        }
        Ok(current)
    }

    #[cfg(feature = "agent_network_mls")]
    fn network_generations(&self) -> Result<(u64, u64), &'static str> {
        let state = self
            .state
            .lock()
            .map_err(|_| "network_policy_unavailable")?;
        let now = super::now_ms().map_err(|_| "network_policy_unavailable")?;
        let snapshot = state
            .snapshot
            .as_ref()
            .ok_or("network_policy_unavailable")?;
        if snapshot.expires_at_ms <= now
            || !super::policy_store_authority::authority_unchanged_fenced(self)
        {
            return Err("network_policy_stale");
        }
        Ok((snapshot.generation, state.context_generation))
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
