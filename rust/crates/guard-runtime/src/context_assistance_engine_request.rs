use super::*;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    List,
    ListAgents,
    Data,
    ForgetHistory,
    ForgetSaved,
    ResumeErasure,
    Proposals {
        scope_id: String,
    },
    Proposal {
        scope_id: String,
        proposal_id: String,
    },
    AdmitProposal {
        scope_id: String,
        proposal_id: String,
    },
    #[cfg(feature = "agent_network_mls")]
    ShareClusterNote {
        session_id: String,
        handoff: Box<crate::context_assistance_agents::Handoff>,
    },
    #[cfg(feature = "agent_network_mls")]
    PendingClusterShares {
        network_id: String,
        device_ref: String,
        scope_id: String,
        proposal_id: String,
        note_id: String,
    },
    #[cfg(feature = "agent_network_mls")]
    CancelClusterNote {
        session_id: String,
        target_scope_id: String,
        scope_id: String,
        share_id: String,
    },
    #[cfg(feature = "agent_network_mls")]
    AdmitNetworkContext {
        scope_id: String,
        package_id: String,
        ciphertext_digest: String,
    },
    #[cfg(feature = "agent_network_mls")]
    ApproveNetworkContextSend {
        scope_id: String,
        recipient_uaid: String,
        envelope: Box<guard_contracts::AgentNetworkCiphertextEnvelopeV1>,
    },
    #[cfg(feature = "agent_network_mls")]
    PrepareNetworkWork {
        scope_id: String,
        work_id: String,
        launch: Box<guard_swarm::Launch>,
    },
    #[cfg(feature = "agent_network_mls")]
    LaunchNetworkWork {
        scope_id: String,
        review_id: String,
        approval: Box<guard_contracts::ApprovalGateGrantWireV1>,
    },
    RejectProposal {
        scope_id: String,
        proposal_id: String,
    },
    ClearNotes {
        scope_id: String,
    },
    History {
        scope_id: String,
        #[serde(default)]
        decision_id: Option<String>,
    },
    HistoryDetail {
        scope_id: String,
        history_id: String,
    },
    Grant {
        workspace: PathBuf,
        app: String,
        sources: Vec<String>,
        #[serde(default)]
        shared_notes: NotesAccess,
    },
    Refresh {
        scope_id: String,
    },
    Withdraw {
        scope_id: String,
        source_id: String,
    },
    Revoke {
        scope_id: String,
        keep_scope_id: Option<String>,
    },
    Compile {
        scope_id: String,
        query: String,
    },
    Explain {
        scope_id: String,
        snapshot_id: String,
    },
    Action {
        scope_id: String,
        decision_id: String,
        #[serde(default)]
        snapshot_id: Option<String>,
    },
    Clear,
    AuthorizeAgent {
        session_id: String,
        scope_id: String,
    },
    RevokeAgent {
        session_id: String,
    },
}
