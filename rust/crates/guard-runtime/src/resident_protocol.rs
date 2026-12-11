use guard_command::CommandModelRequestV1;
use guard_contracts::{
    ApplyStoredPackagePolicyRequestV1, ApprovalBulkEligibilityRequestV1,
    ApprovalChallengeRequestV3, ApprovalChallengeRequestV4, ApprovalConsumeRequestV3,
    ApprovalConsumeRequestV4, ApprovalGateRequestV1, ApprovalProofRequestV1,
    ApprovalQueueIdentityRequestV1, ApprovalResolutionPlanRequestV1,
    ApprovalReuseDiagnosticRequestV1, ApprovalReuseRequestV1, ApprovalScopeRequestV1,
    ApprovalValidateRequestV3, ApprovalValidateRequestV4, ArtifactRiskRequestV1,
    CiscoPreflightRequestV1, ClaimApprovalReuseDecisionsRequestV1, CodexRequestResumeRequestV1,
    CommandEffectBatchRequestV1, CommandEffectRequestV1, CompoundGitInspectionRequestV1,
    ConnectorSetupContextRequestV1, ConsumerArtifactComposeRequestV1,
    ConsumerArtifactProjectRequestV1, ContainedExecuteRequestV1, ContainedNodeExecuteRequestV2,
    ContainedPackageScriptExecuteRequestV1, ContainedTypescriptExecuteRequestV2,
    ContainedWorkspaceWriteExecuteRequestV1, ContextDigestRequestV1,
    ContributedMcpDecisionRequestV1, CursorObserverProofRequestV1, DaemonHandlerRequestV1,
    DaemonLifecycleDecisionRequestV1, DaemonRouteRequestV1, DataFlowAnalyzeRequestV1,
    GitExecutionSafetyRequestV1, GithubCliClassifyRequestV1, GuardHookEnvelopeV2,
    GuardStoreRequestV1, HookAdapterRequestV1, HookArtifactComposeRequestV1,
    HookAuthorityStateRequestV1, HookDecisionRequestV1, HookLocalCliRuleRequestV1,
    LocalCliGrantRequestV1, LocalCliHelpParseRequestV1, LocalCliHookRequestV1,
    LocalCliReallowRequestV1, LocalMcpGrantRequestV1, LocalToolEligibilityRequestV1,
    LocalToolGrantRequestV1, McpClassificationRequestV1, McpProxyDecisionRequestV1,
    McpRuntimeEvidenceRequestV1, McpStdioProbeRequestV1, McpStdioSessionCloseRequestV1,
    McpStdioSessionOpenRequestV1, McpStdioSessionRecvRequestV1, McpStdioSessionSendRequestV1,
    McpToolCallIdentityRequestV1, McpToolEvidenceRequestV1, McpToolPolicyDecideRequestV1,
    NativeExactActionRequestV1, NativeHookRequestV1, PackageAdvisoryIdsRequestV1,
    PackageApprovalHashRequestV1, PackageAuditProjectionRequestV1, PackageAuthorityDecideRequestV1,
    PackageContextBuildRequestV1, PackageEvaluationComposeRequestV1,
    PackageEvaluationViewRequestV1, PackageIntentParseRequestV1, PackagePolicyResolveRequestV1,
    PackagePostureRequestV1, PackageProtectFinalizeRequestV1, PackageRequestArtifactRequestV1,
    PolicyBundleAuthorityRequestV1, PolicyDecisionLookupRequestV1, PolicyIntegrityRowsRequestV1,
    PromptAnalyzeRequestV1, ProtectRequestRequestV1, RequestContextRequestV1,
    RunnerAuthorityRequestV1, RuntimeCapabilitiesV1, RuntimeDetectorRunRequestV1,
    ShimAdminRequestV2, SkillDirectoryIdentityRequestV1, SupplyChainBundleVerifyRequestV1,
    SupplyChainEvalRequestV1, TrustAttestationVerifyRequestV1, WorkspaceInventoryRequestV1,
    MAX_NATIVE_RESPONSE_BYTES, NATIVE_APPROVAL_ERROR_CODES, NATIVE_PROTOCOL_VERSION,
    NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES,
};
use serde::Deserialize;
use serde_json::Value;
// Evaluation lives in `resident_ops.rs`; re-exported so `crate::resident_protocol::`
// call sites and the approval-contract token surface stay stable.
pub(crate) use crate::resident_ops::evaluate_resident_bytes;

pub(crate) fn capabilities() -> RuntimeCapabilitiesV1 {
    let mut features = vec![
        "post-tool-inline-v1".into(),
        "post-tool-source-read-v1".into(),
        "oneshot-v1".into(),
        "framed-serve-v1".into(),
        "resident-protocol-v2".into(),
        "bounded-admission-v2".into(),
        "overload-signal-v1".into(),
        "panic-containment-v1".into(),
        "rule-contract-v2".into(),
        "pre-tool-command-model-shadow-v1".into(),
        "resident-command-model-shadow-v1".into(),
        "rich-command-model-v1".into(),
        "pre-tool-command-authority-v1".into(),
        crate::oneshot::PRE_TOOL_PATH_CONTEXT_FEATURE.into(),
        crate::oneshot::PRE_TOOL_EXECUTION_ENVIRONMENT_FEATURE.into(),
        "pre-tool-generic-authority-v1".into(),
        guard_contracts::NATIVE_COMMAND_PROGRAM_CAPABILITY.into(),
        guard_contracts::NATIVE_COMMAND_CONTROL_FENCE_CAPABILITY.into(),
        "policy-snapshot-v3".into(),
        "policy-snapshot-push-v1".into(),
        "policy-snapshot-resident-generation-v1".into(),
        "policy-snapshot-direct-lane-v1".into(),
        crate::hook_direct::HOOK_DIRECT_FEATURE.into(),
        crate::hook_direct::HOOK_DIRECT_DEADLINE_AT_FEATURE.into(),
        crate::hook_direct::HOOK_DIRECT_CONTAINED_ROUTE_FEATURE.into(),
        crate::hook_direct::HOOK_DIRECT_PERMISSION_NOTICE_FEATURE.into(),
        crate::hook_direct::HOOK_DIRECT_SAVED_DECISION_FEATURE.into(),
        crate::hook_direct::HOOK_DIRECT_CONNECTOR_NOTICE_FEATURE.into(),
        crate::hook_direct::HOOK_DIRECT_ACTIVITY_RECORD_FEATURE.into(),
        crate::hook_direct::HOOK_DIRECT_STRUCTURED_OUTPUT_FEATURE.into(),
        crate::policy_store::policy_store_direct_lane::HOOK_DIRECT_REVIEW_FACTS_FEATURE.into(),
        crate::hook_direct_evidence::HOOK_DIRECT_EVIDENCE_FEATURE.into(),
        crate::hook_direct_evidence::HOOK_DIRECT_EVIDENCE_BATCH_FEATURE.into(),
        crate::hook_payload_facts_op::HOOK_PAYLOAD_FACTS_FEATURE.into(),
        crate::hook_review_binding_op::HOOK_REVIEW_BINDING_FEATURE.into(),
        crate::hook_policy_admission_op::HOOK_POLICY_ADMISSION_FEATURE.into(),
        crate::hook_connector_facts_op::HOOK_CONNECTOR_FACTS_FEATURE.into(),
        crate::hook_policy_fence_window_op::HOOK_POLICY_FENCE_WINDOW_FEATURE.into(),
        crate::hook_policy_fence_window_op::HOOK_REVIEW_FENCE_FEATURE.into(),
        crate::hook_policy_fence_window_op::HOOK_POLICY_FENCE_WINDOW_WRITE_FEATURE.into(),
        crate::hook_policy_fence_window_op::HOOK_POLICY_FENCE_WINDOW_WAIT_FEATURE.into(),
        crate::policy_store::policy_store_direct_lane::subdirectory::WORKSPACE_OVERLAY_READINESS_FEATURE.into(),
        crate::directory_trust::DIRECTORY_TRUST_FEATURE.into(),
        crate::directory_trust::HOOK_PATH_RULES_FEATURE.into(),
        crate::mcp_relay_decide::MCP_RELAY_DECIDE_FEATURE.into(),
        crate::mcp_relay_servers::MCP_RELAY_SERVER_REPORT_FEATURE.into(),
        "hook-envelope-v2".into(),
        "hook-harness-response-v1".into(),
        // The edge checks its own result and receipt before it answers.
        "edge-self-check-v1".into(),
        // The edge answers with the request id the envelope carried, on the
        // result and on the receipt alike.
        crate::edge::REQUEST_BINDING_FEATURE.into(),
        // The edge mediates a Pi or Oh My Pi `PostToolUse` against the managed
        // structured-output policy the envelope carries.
        "edge-structured-output-v1".into(),
        crate::edge_structured::DIRECT_LANE_FEATURE.into(),
        "git-execution-context-v1".into(),
        "native-resident-client-v1".into(),
        "shell-helpers-v1".into(),
        "native-resident-lifecycle-v1".into(),
        "secrets-cli-v1".into(),
        crate::runtime_identity::FEATURE.into(),
        crate::runtime_identity::BUNDLE_FEATURE.into(),
        crate::runtime_identity_probe::FEATURE.into(),
        crate::runtime_identity_instances::FEATURE.into(),
        crate::runtime_identity_instance_store::FEATURE.into(),
        crate::runtime_identity_launch::FEATURE.into(),
        guard_plugin_kit::FEATURE.into(),
        guard_plugin_telemetry::FEATURE.into(),
        crate::cloud_bundle_command::FEATURE.into(),
        crate::cloud_event_command::FEATURE.into(),
        crate::cloud_event_command::RECEIPTS_FEATURE.into(),
        crate::cloud_event_command::REQUEST_FEATURE.into(),
        crate::cloud_event_command::COMMAND_LEASE_FEATURE.into(),
        crate::cloud_event_command::COMMAND_REPORT_FEATURE.into(),
        crate::cloud_event_command::OAUTH_REFRESH_FEATURE.into(),
        crate::cloud_event_command::OAUTH_REFRESH_CIRCUIT_FEATURE.into(),
        crate::plugin_telemetry_host::FEATURE.into(),
        crate::workspace_snapshot::FEATURE.into(),
        crate::workspace_snapshot::SECRETS_FEATURE.into(),
        crate::workspace_snapshot::SKILLS_FEATURE.into(),
        crate::workspace_snapshot::HOOKS_FEATURE.into(),
        crate::workspace_snapshot::PLUGINS_FEATURE.into(),
        crate::workspace_snapshot::WORKFLOWS_FEATURE.into(),
        crate::workspace_snapshot::EDITOR_TASKS_FEATURE.into(),
        crate::workspace_snapshot::INSTRUCTIONS_FEATURE.into(),
        crate::workspace_snapshot::export_preview::FEATURE.into(),
        crate::workspace_fix::FEATURE.into(),
        crate::workspace_mcp_config::FEATURE.into(),
        guard_plugin_telemetry::UPDATES_FEATURE.into(),
        crate::local_cli_discover::FEATURE.into(),
    ];
    features.extend(
        crate::resident_op_features::RESIDENT_OP_FEATURES
            .iter()
            .chain(crate::resident_op_features::NATIVE_HELPER_FEATURES)
            .map(|feature| (*feature).into()),
    );
    if cfg!(windows) {
        features.push("authenticated-loopback-resident-v1".into());
    }
    // The MCP stdio session child runs in a process group on unix and in a
    // kill-on-close JobObject on Windows.
    if cfg!(any(unix, windows)) {
        features.push(guard_contracts::MCP_STDIO_SESSION_FEATURE.into());
    }
    if cfg!(unix) {
        features.push("authenticated-unix-resident-v1".into());
        // Features gated cfg(unix) in resident_ops::evaluate_resident_bytes must
        // not be advertised elsewhere, or callers route work the binary cannot honor.
        features.push(guard_contracts::CONTAINED_EXECUTION_FEATURE.into());
        // The module is #[cfg(unix)]. A runtime cfg! check still type-checks
        // this path on Windows, where the module is not compiled.
        #[cfg(unix)]
        features.push(crate::binding_capture_op::BINDING_CAPTURE_FEATURE.into());
    }
    // Unpacking extracts with the pinned macOS `ditto`, so only a macOS
    // runtime offers it.
    #[cfg(target_os = "macos")]
    features.push("native-desktop-core-onedir-v1".into());
    features.push(crate::mcp_relay::RELAY_FEATURE.into());
    features.push(crate::hook_evidence_writer_op::HOOK_EVIDENCE_WRITER_FEATURE.into());
    features.push(crate::hook_evidence_writer_op::HOOK_EVIDENCE_POST_TOOL_FEATURE.into());
    features.push(crate::hook_evidence_writer_op::HOOK_POST_TOOL_EDGE_EVIDENCE_FEATURE.into());
    features.push(crate::hook_evidence_writer_op::HOOK_EVIDENCE_PRE_TOOL_FEATURE.into());
    features.push(crate::hook_evidence_writer_op::HOOK_EVIDENCE_FINAL_PRE_TOOL_FEATURE.into());
    features.push(crate::hook_evidence_writer_op::HOOK_EDGE_EVIDENCE_FEATURE.into());
    features.push(crate::claude_session_start::SESSION_START_FEATURE.into());
    features.push(crate::claude_hook_bridge::BRIDGE_FEATURE.into());
    features.push(crate::codex_hook_bridge::BRIDGE_FEATURE.into());
    features.push(crate::bounded_hook_bridge::BRIDGE_FEATURE.into());
    features.push(crate::bounded_hook_bridge::MUSE_BRIDGE_FEATURE.into());
    features.push(crate::cursor_hook_bridge::BRIDGE_FEATURE.into());
    features.push(crate::pi_hook_bridge::BRIDGE_FEATURE.into());
    features.push(crate::cline_hook_worker::WORKER_FEATURE.into());
    features.push(crate::daemon_edge::standalone::SERVE_FEATURE.into());
    features.push(guard_contracts::SKILL_DIRECTORY_IDENTITY_FEATURE.into());
    features.push(guard_contracts::SKILL_DOCUMENT_EVIDENCE_FEATURE.into());
    let (program_digest, catalog_digest, trust_digest) =
        guard_command::native_command_program::packaged_program_digests();
    RuntimeCapabilitiesV1 {
        protocol_version: NATIVE_PROTOCOL_VERSION,
        runtime_version: crate::PACKAGE_VERSION.to_owned(),
        rule_digest: guard_rule_contract::rule_digest(),
        build_sha: crate::BUILD_SHA.to_owned(),
        target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        features,
        program_digest,
        catalog_digest,
        trust_digest,
    }
}
#[derive(Debug, Deserialize)]
#[serde(tag = "operation", content = "request", rename_all = "snake_case")]
pub(crate) enum ResidentOperationV1 {
    Swarm(crate::swarm_op::Request),
    ContextAssistance(crate::context_assistance_op::Request),
    ContextAgent(crate::context_assistance_agent_op::Request),
    ArchiveAcquisition(guard_contracts::ArchiveAcquisitionRequestV1),
    CommandModel(CommandModelRequestV1),
    RichCommandModel(crate::rich_command_model_op::RichCommandModelRequest),
    PreToolUse(crate::oneshot::PreToolRequestV1),
    PolicySnapshotPush(Value),
    HookDirect(crate::hook_direct::HookDirectRequestV1),
    HookDirectEvidenceDrain(crate::hook_direct_evidence::HookDirectEvidenceDrainRequestV1),
    HookDirectEvidenceCommit(crate::hook_direct_evidence::HookDirectEvidenceCommitRequestV1),
    McpRelayDecide(crate::mcp_relay_decide::McpRelayDecideRequestV1),
    McpRelayCommit(crate::mcp_relay_pending::McpRelayCommitRequestV1),
    McpRelayReady(crate::mcp_relay_ready::McpRelayReadyRequestV1),
    McpRelayClaim(crate::mcp_relay_claims::McpRelayClaimRequestV1),
    McpRelayServerReport(crate::mcp_relay_servers::McpRelayServerReportRequestV1),
    ApprovalChallenge(ApprovalChallengeRequestV3),
    ApprovalValidate(ApprovalValidateRequestV3),
    ApprovalConsume(ApprovalConsumeRequestV3),
    ApprovalChallengeV4(ApprovalChallengeRequestV4),
    ApprovalValidateV4(ApprovalValidateRequestV4),
    ApprovalConsumeV4(ApprovalConsumeRequestV4),
    WorkspaceReviewAuthorityEnroll(WorkspaceReviewAuthorityEnrollRequestV1),
    WorkspaceReviewContext(WorkspaceReviewContextRequestV1),
    WorkspaceReviewLocalSummary(WorkspaceReviewContextRequestV1),
    WorkspaceReviewLocalQueue(WorkspaceReviewLocalQueueRequestV1),
    WorkspaceReviewDecision(WorkspaceReviewDecisionRequestV1),
    ContextDigest(ContextDigestRequestV1),
    SecretBroker(crate::secret_broker::Request),
    SecretExecute(Box<crate::secret_execute::Request>),
    SecretHook(crate::secret_hook::Request),
    DirectoryTrust(crate::directory_trust::DirectoryTrustRequestV1),
    CommandEffectDecide(CommandEffectRequestV1),
    CommandEffectDecideBatch(CommandEffectBatchRequestV1),
    ApprovalReuseDecide(ApprovalReuseRequestV1),
    NativeBashPrepare(guard_contracts::NativeBashPrepareRequestV1),
    NativeBashExecute(guard_contracts::NativeBashExecuteRequestV1),
    NativeBashCancel(guard_contracts::NativeBashCancelRequestV1),
    NativeBashActivity(guard_contracts::NativeBashActivityRequestV1),
    NativeBashAck(guard_contracts::NativeBashAckRequestV1),
    NativeBashReviewCheck(guard_contracts::NativeBashReviewCheckRequestV1),
    ComposioRole(guard_contracts::ComposioRoleRequestV1),
    ProjectIdentity(guard_contracts::ProjectIdentityRequestV1),
    ExtensionControl(guard_contracts::ExtensionControlRequestV1),
    ExtensionAllowHint(guard_contracts::ExtensionAllowHintRequestV1),
    ExtensionReviewHint(
        crate::hook_direct::saved_decision::review_hint::op::ExtensionReviewHintRequestV1,
    ),
    ApprovalExtensionRecommendation(guard_contracts::ApprovalExtensionRecommendationRequestV1),
    GithubCliClassify(GithubCliClassifyRequestV1),
    CommandJobPlan(guard_contracts::CommandJobPlanRequestV1),
    GithubWorkflowPrepare(guard_contracts::GithubWorkflowPrepareRequestV1),
    ProtectRequest(ProtectRequestRequestV1),
    ProtectAdvisoryMerge(guard_contracts::ProtectAdvisoryMergeRequestV1),
    ClaimApprovalReuseDecisions(ClaimApprovalReuseDecisionsRequestV1),
    ApprovalReuseDiagnostic(ApprovalReuseDiagnosticRequestV1),
    ApprovalBulkEligibility(ApprovalBulkEligibilityRequestV1),
    CodexRequestResume(CodexRequestResumeRequestV1),
    ApprovalQueueIdentity(ApprovalQueueIdentityRequestV1),
    ExtensionControlTerminal(guard_contracts::ExtensionControlTerminalRequestV1),
    ApprovalResolutionPlan(ApprovalResolutionPlanRequestV1),
    ApprovalScope(ApprovalScopeRequestV1),
    ApprovalScopeSelect(guard_contracts::ApprovalScopeSelectRequestV1),
    ApprovalResolutionEligibility(guard_contracts::ApprovalResolutionEligibilityRequestV1),
    CommandCapability(guard_contracts::CommandCapabilityRequestV1),
    CommandCapabilityIssue(guard_contracts::CommandCapabilityIssueRequestV1),
    CommandEnvelope(guard_contracts::CommandEnvelopeRequestV1),
    ContainedWrapperPlan(guard_contracts::ContainedWrapperPlanRequestV1),
    ApprovalPersistSelect(guard_contracts::ApprovalPersistSelectRequestV1),
    HookRender(guard_contracts::HookRenderRequestV1),
    HookPayloadFacts(crate::hook_payload_facts_op::HookPayloadFactsRequestV1),
    HookReviewBinding(crate::hook_review_binding_op::HookReviewBindingRequestV1),
    HookReviewPauseEffect(crate::hook_review_pause_effect_op::Request),
    HookPolicyAdmission(crate::hook_policy_admission_op::HookPolicyAdmissionRequestV1),
    HookReviewPause(crate::hook_review_pause_op::Request),
    HookConnectorFacts(crate::hook_connector_facts_op::HookConnectorFactsRequestV1),
    HookPolicyFenceWindow(crate::hook_policy_fence_window_op::HookPolicyFenceWindowRequestV1),
    AgentNetworkHook(guard_contracts::AgentNetworkHookEffectV1),
    HookWorkspaceOverlayReadiness(
        crate::policy_store::policy_store_direct_lane::subdirectory::WorkspaceOverlayReadinessRequest,
    ),
    GuardStore(GuardStoreRequestV1),
    HookEvidenceWriter(crate::hook_evidence_writer_op::HookEvidenceWriterRequestV1),
    ApprovalGate(ApprovalGateRequestV1),
    PackageIntentParse(PackageIntentParseRequestV1),
    PackageIntentExtract(guard_contracts::PackageIntentExtractRequestV1),
    PackageRequestArtifact(PackageRequestArtifactRequestV1),
    SupplyChainEval(SupplyChainEvalRequestV1),
    ApplyStoredPackagePolicy(ApplyStoredPackagePolicyRequestV1),
    PackageAuthorityDecide(PackageAuthorityDecideRequestV1),
    #[allow(dead_code)]
    ContainedNodeExecute(ContainedNodeExecuteRequestV2),
    #[allow(dead_code)]
    ContainedTypescriptExecute(ContainedTypescriptExecuteRequestV2),
    #[allow(dead_code)]
    ContainedPackageScriptExecute(ContainedPackageScriptExecuteRequestV1),
    #[allow(dead_code)]
    ContainedWorkspaceWriteExecute(ContainedWorkspaceWriteExecuteRequestV1),
    #[allow(dead_code)]
    ContainedExecute(ContainedExecuteRequestV1),
    #[allow(dead_code)]
    ContainmentHealthProbe(guard_contracts::ContainmentHealthProbeRequestV1),
    ShimAdmin(ShimAdminRequestV2),
    PackageContextBuild(PackageContextBuildRequestV1),
    McpStdioProbe(McpStdioProbeRequestV1),
    McpStdioCancel(McpStdioCancelRequest),
    McpStdioSessionOpen(McpStdioSessionOpenRequestV1),
    McpStdioSessionSend(McpStdioSessionSendRequestV1),
    McpStdioSessionRecv(McpStdioSessionRecvRequestV1),
    McpStdioSessionClose(McpStdioSessionCloseRequestV1),
    PackageAdvisoryIds(PackageAdvisoryIdsRequestV1),
    PackageEvaluationCompose(PackageEvaluationComposeRequestV1),
    PackageReviewPlan(guard_contracts::PackageReviewPlanRequestV1),
    PackageApprovalHash(PackageApprovalHashRequestV1),
    PackagePolicyResolve(PackagePolicyResolveRequestV1),
    PackageProtectFinalize(PackageProtectFinalizeRequestV1),
    PackageEvaluationView(Box<PackageEvaluationViewRequestV1>),
    PackageWorkspaceScope(guard_contracts::PackageWorkspaceScopeRequestV1),
    PackagePosture(PackagePostureRequestV1),
    PackageAuditProjection(PackageAuditProjectionRequestV1),
    WorkspaceInventory(WorkspaceInventoryRequestV1),
    PolicyDecisionLookup(Box<PolicyDecisionLookupRequestV1>),
    PolicyDocumentDecide(guard_contracts::PolicyDocumentDecisionRequestV1),
    CommandPolicyDecide(guard_contracts::CommandPolicyDecisionRequestV1),
    CommandExpressionValidate(guard_contracts::CommandExpressionValidationRequestV1),
    ReviewedInvocationBindingsValidate(guard_contracts::ReviewedInvocationBindingsRequestV1),
    GitExecutionSafety(GitExecutionSafetyRequestV1),
    CompoundGitInspection(CompoundGitInspectionRequestV1),
    PolicyBundleAuthority(PolicyBundleAuthorityRequestV1),
    McpRuntimeEvidence(McpRuntimeEvidenceRequestV1),
    RuntimeDetectorRun(RuntimeDetectorRunRequestV1),
    RunnerAuthority(RunnerAuthorityRequestV1),
    LocalCliGrantDecide(LocalCliGrantRequestV1),
    LocalCliReallow(LocalCliReallowRequestV1),
    LocalCliHelpParse(LocalCliHelpParseRequestV1),
    LocalCliHook(LocalCliHookRequestV1),
    HookLocalCliRule(HookLocalCliRuleRequestV1),
    ConnectorSetupContext(ConnectorSetupContextRequestV1),
    ArtifactRisk(ArtifactRiskRequestV1),
    SupplyChainBundleVerify(SupplyChainBundleVerifyRequestV1),
    TrustAttestationVerify(TrustAttestationVerifyRequestV1),
    LocalToolEligibility(LocalToolEligibilityRequestV1),
    LocalToolGrant(LocalToolGrantRequestV1),
    ShellHelpers(crate::shell_helpers_op::ShellHelpersRequest),
    ExactCloudReview(crate::exact_cloud_review::ExactCloudReviewResidentRequest),
    ApprovalProofDecide(ApprovalProofRequestV1),
    CursorObserverProof(CursorObserverProofRequestV1),
    HookAuthorityState(HookAuthorityStateRequestV1),
    ExtensionControlAuthority(Box<guard_contracts::ExtensionControlAuthorityRequestV1>),
    CommandPackRecord(guard_contracts::CommandPackRecordRequestV1),
    PolicyIntegrityRows(PolicyIntegrityRowsRequestV1),
    HookDecide(HookDecisionRequestV1),
    DaemonRoute(DaemonRouteRequestV1),
    DaemonHandler(DaemonHandlerRequestV1),
    HookAdapter(HookAdapterRequestV1),
    HookArtifactCompose(HookArtifactComposeRequestV1),
    HookArtifactFacts(guard_contracts::HookArtifactFactsRequestV1),
    InventoryItemClassification(guard_contracts::InventoryItemClassificationRequestV1),
    InventorySnapshotDigest(guard_contracts::InventorySnapshotDigestRequestV1),
    InventorySourceEvidence(guard_contracts::InventorySourceEvidenceRequestV1),
    InventoryScanFindings(guard_contracts::InventoryScanFindingsRequestV1),
    CodexHookIdentity(guard_contracts::CodexHookIdentityRequestV1),
    CodexHookFileIdentity(guard_contracts::CodexHookFileIdentityRequestV1),
    InventoryScanTargets(guard_contracts::InventoryScanTargetsRequestV1),
    ArtifactContentHash(guard_contracts::ArtifactContentHashRequestV1),
    ConsumerArtifactCompose(ConsumerArtifactComposeRequestV1),
    ConsumerArtifactProject(ConsumerArtifactProjectRequestV1),
    McpToolEvidence(McpToolEvidenceRequestV1),
    LocalMcpGrantDecide(LocalMcpGrantRequestV1),
    McpProxyDecide(McpProxyDecisionRequestV1),
    CiscoPreflight(CiscoPreflightRequestV1),
    DaemonLifecycleDecide(DaemonLifecycleDecisionRequestV1),
    ContributedMcpDecide(ContributedMcpDecisionRequestV1),
    RequestContextBuild(RequestContextRequestV1),
    McpToolPolicyDecide(McpToolPolicyDecideRequestV1),
    McpToolCallIdentity(McpToolCallIdentityRequestV1),
    McpClassify(McpClassificationRequestV1),
    NativeExactAction(NativeExactActionRequestV1),
    SkillDirectoryIdentity(SkillDirectoryIdentityRequestV1),
    SkillWorkflowPreflight(guard_contracts::SkillWorkflowPreflightRequestV1),
    NetworkProtectionVerify(guard_contracts::NetworkProtectionVerifyRequestV1),
    #[cfg(unix)]
    CodexBindingCapture(crate::binding_capture_op::CodexBindingCaptureRequestV1),
    #[allow(dead_code)]
    PromptAnalyze(PromptAnalyzeRequestV1),
    CatalogRead(guard_command::catalog_read_model::CatalogReadRequestV1),
    CatalogReadV2(guard_command::catalog_read_model::discovery::CatalogReadRequestV2),
    CatalogPrepareV1(guard_command::catalog_prepare::Request),
    CatalogReadPreparedV1(guard_command::catalog_prepare::ReadRequest),
    CloudCatalog(Value),
    DiscoveryPlacementProject(crate::discovery_placement_op::DiscoveryPlacementProjectRequest),
    ReleaseFeedProject(crate::release_feed_op::ReleaseFeedProjectRequest),
    WindowsPrivateState(crate::windows_private_state::resident::ResidentRequest),
    DataFlowAnalyze(DataFlowAnalyzeRequestV1),
    ToolActionRequestIdentity(guard_contracts::ToolActionRequestIdentityRequestV1),
    RuntimeArtifactIdentity(guard_contracts::RuntimeArtifactIdentityRequestV1),
    VerifiedReadDecision(guard_contracts::VerifiedReadDecisionRequestV1),
    InventoryUrlRedaction(guard_contracts::InventoryUrlRedactionRequestV1),
    VerifiedReadExecute(guard_contracts::VerifiedReadExecuteRequestV1),
    AibomReportSummaries(guard_contracts::AibomReportSummariesRequestV1),
    RetryLineageCapture(guard_contracts::RetryLineageCaptureRequestV1),
    AdapterStateIntegrity(guard_contracts::AdapterStateIntegrityRequestV1),
    ProtectionHealthReport(guard_contracts::ProtectionHealthReportRequestV1),
    ProtectionHealthFacts(guard_contracts::ProtectionHealthFactsRequestV1),
    ResidentHealth(guard_contracts::ResidentHealthRequestV1),
    Health(Value),
    Shutdown(Value),
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct McpStdioCancelRequest {
    pub(crate) request_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkspaceReviewDecisionRequestV1 {
    pub(crate) request_id: String,
    pub(crate) decision: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkspaceReviewContextRequestV1 {
    pub(crate) request_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkspaceReviewLocalQueueRequestV1 {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkspaceReviewAuthorityEnrollRequestV1 {
    pub(crate) record_path: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum ResidentRequestV1 {
    Operation(Box<ResidentOperationV1>),
    Edge(Box<GuardHookEnvelopeV2>),
    Hook(NativeHookRequestV1),
}

pub(crate) fn strict_json_value(bytes: &[u8]) -> Result<Value, String> {
    crate::strict_json::parse(bytes)
}

pub(crate) fn encode_response<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let encoded =
        serde_json::to_vec(value).map_err(|_| "native_response_encode_failed".to_owned())?;
    if encoded.len() > MAX_NATIVE_RESPONSE_BYTES {
        return Err("native_response_too_large".to_owned());
    }
    Ok(encoded)
}

pub(crate) fn error_response(code: &'static str, retryable: bool) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"error": code, "retryable": retryable})).unwrap_or_else(
        |_| b"{\"error\":\"native_response_encode_failed\",\"retryable\":false}".to_vec(),
    )
}

/// How long a recovery caller waits between attempts after the resident
/// refused a request as retryable, such as `native_overloaded`.
pub(crate) const REFUSAL_RETRY_PAUSE: std::time::Duration = std::time::Duration::from_millis(25);

/// Whether a reply is an [`error_response`] the resident marked retryable.
/// A recovery caller retries such a refusal instead of treating it as no
/// answer, since a burst can briefly fill the queue a small frame lands in.
pub(crate) fn is_retryable_refusal(reply: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(reply).is_ok_and(|value| {
        value.get("error").is_some_and(serde_json::Value::is_string)
            && value.get("retryable").and_then(serde_json::Value::as_bool) == Some(true)
    })
}

pub(crate) fn safe_error_response(code: &str, retryable: bool) -> Vec<u8> {
    if NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES.contains(&code)
        || NATIVE_APPROVAL_ERROR_CODES.contains(&code)
        || guard_contracts::NATIVE_COMMAND_CONTROL_ERROR_CODES.contains(&code)
    {
        return serde_json::to_vec(&serde_json::json!({
            "error": code,
            "retryable": retryable,
        }))
        .unwrap_or_else(|_| error_response("native_response_encode_failed", false));
    }
    serde_json::to_vec(&serde_json::json!({
        "error": "native_request_invalid_json",
        "retryable": retryable,
    }))
    .unwrap_or_else(|_| error_response("native_request_invalid_json", retryable))
}

#[cfg(test)]
#[path = "resident_protocol_tests.rs"]
mod tests;
