use super::*;

// Retain replay protection until expiry without retaining a completed packet.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::agent_network_local::broker::inbox_setup::questions) struct Completion {
    pub(super) handle: String,
    pub(super) request: String,
    pub(super) conversation: Option<String>,
    pub(super) digest: String,
    pub(super) epoch: u64,
    pub(super) expiry: String,
    pub(super) state: String,
}

impl Endpoint {
    pub(super) fn complete_exchange(&mut self, index: usize, state: &str) {
        let e = self.exchanges.swap_remove(index);
        self.completed.push(Completion {
            handle: e.handle,
            request: e.request,
            conversation: e.conversation,
            digest: e.digest,
            epoch: e.packet.epoch,
            expiry: e.packet.expires_at,
            state: state.into(),
        });
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::agent_network_local::broker::inbox_setup::questions) struct Access {
    pub(super) handle: String,
    pub(super) expiry: String,
    pub(super) allowed: bool,
    #[serde(default)]
    pub(super) written_replies: bool,
    #[serde(default)]
    pub(super) slot: String,
    #[serde(default)]
    pub(super) project: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::agent_network_local::broker::inbox_setup::questions) struct Exchange {
    pub(super) handle: String,
    pub(super) request: String,
    pub(super) reply: bool,
    #[serde(default)]
    pub(super) kind: Option<String>,
    pub(super) digest: String,
    pub(super) submitted: bool,
    // Opaque local return route. Never put a provider chat ID in an envelope.
    pub(super) conversation: Option<String>,
    #[serde(default)]
    pub(super) finished: bool,
    pub(super) packet: AgentNetworkCiphertextEnvelopeV1,
}
