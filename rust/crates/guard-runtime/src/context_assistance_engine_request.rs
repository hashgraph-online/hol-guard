use super::*;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    List,
    ListAgents,
    #[cfg(feature = "agent_network_mls")]
    GrantClusterProjects {
        network_id: String,
        device_ref: String,
        workspace: PathBuf,
        apps: Vec<String>,
        previous_thread: Option<String>,
    },
    #[cfg(feature = "agent_network_mls")]
    ClusterDraft {
        network_id: String,
        device_ref: String,
        update: Option<draft::Edit>,
    },
    #[cfg(feature = "agent_network_mls")]
    StartClusterThread {
        inboxes: Option<thread::inbox::Plan>,
        continues: Option<String>,
        draft_revision: Option<String>,
        network_id: String,
        device_ref: String,
        participants: Vec<(String, String)>,
        message: String,
        attachment: Option<thread::Selection>,
    },
    #[cfg(feature = "agent_network_mls")]
    ClusterAsk {
        network_id: String,
        device_ref: String,
    },
    #[cfg(feature = "agent_network_mls")]
    AllowClusterAsk {
        network_id: String,
        device_ref: String,
        workspace: PathBuf,
        apps: Vec<String>,
        inbox: Option<thread::ask::InboxChoice>,
    },
    #[cfg(feature = "agent_network_mls")]
    ReleaseAppMessage {
        network_id: String,
        thread_id: String,
        review_id: String,
    },
    #[cfg(feature = "agent_network_mls")]
    StopClusterAsk {
        network_id: String,
    },
    #[cfg(feature = "agent_network_mls")]
    ClusterThread {
        network_id: String,
    },
    #[cfg(feature = "agent_network_mls")]
    StopClusterThread {
        network_id: String,
        thread_id: String,
    },
    #[cfg(feature = "agent_network_mls")]
    SaveClusterBrief {
        network_id: String,
        device_ref: String,
        scope_id: String,
        text: String,
    },
    #[cfg(feature = "agent_network_mls")]
    SaveClusterReply {
        network_id: String,
        thread_id: String,
        app: String,
        text: String,
    },
    #[cfg(feature = "agent_network_mls")]
    ClusterNotes {
        scope_id: String,
        network_id: Option<String>,
    },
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
    AdmitNetworkContext {
        scope_id: String,
        package_id: String,
        ciphertext_digest: String,
    },
    #[cfg(feature = "agent_network_mls")]
    ConnectClusterPeers {
        #[serde(default)]
        task_coordination: bool,
        #[serde(default)]
        task_introductions: bool,
        #[serde(default)]
        written_replies: bool,
        request_id: String,
        scope_id: String,
        network_id: String,
        epoch: u64,
        routes: Box<[crate::agent_network_local::round_inbox::Route; 2]>,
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
