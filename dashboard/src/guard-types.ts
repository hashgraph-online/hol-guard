import type { GuardApprovalExtensionCoverage } from "./approval-extension-coverage-types";
import type { GuardRuntimeUpgradeAdvice } from "./runtime-upgrade-advice";
import type { GuardApprovalExtensionRecommendation } from "./approval-extension-recommendation-types";
import type { NativeDecisionSelector } from "./context-assistance/native-decision-selector";

export type DecisionScope = "artifact" | "workspace" | "publisher" | "harness" | "global";
export type ApprovalResolutionAction = "allow" | "block";

export type GuardApprovalScopesByAction = Record<ApprovalResolutionAction, DecisionScope[]>;

export type GuardRecommendedScopesByAction = Record<ApprovalResolutionAction, DecisionScope | null>;

export type GuardTaskCapabilityEligibility = {
  eligible: boolean;
  reason_codes: string[];
};

export const GUARD_ACTIONS = [
  "allow",
  "warn",
  "review",
  "require-reapproval",
  "sandbox-required",
  "block",
] as const;

/** The authoritative enforcement actions emitted by Guard. */
export type GuardAction = (typeof GUARD_ACTIONS)[number];

export const GUARD_ACTION_TYPES = [
  "prompt",
  "shell_command",
  "file_read",
  "file_write",
  "mcp_tool",
  "package_script",
  "network_request",
  "config_change",
  "browser_action",
  "harness_start"
] as const;

export type GuardActionType = (typeof GUARD_ACTION_TYPES)[number];

export const GUARD_DECISION_V2_ACTIONS = ["allow", "warn", "ask", "block"] as const;
export const GUARD_DECISION_V2_CONFIDENCES = ["weak", "likely", "strong"] as const;
export const GUARD_RISK_SIGNAL_V2_CATEGORIES = [
  "secret",
  "network",
  "prompt",
  "mcp",
  "skill",
  "supply_chain",
  "encoded",
  "persistence",
  "bypass",
  "false_positive",
  "filesystem",
  "execution",
  "publisher",
  "policy",
  "provenance"
] as const;
export const GUARD_RISK_SIGNAL_V2_SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export const GUARD_RISK_SIGNAL_V2_REDACTION_LEVELS = ["none", "summary", "redacted"] as const;

export type GuardDecisionV2Action = (typeof GUARD_DECISION_V2_ACTIONS)[number];
export type GuardDecisionV2Confidence = (typeof GUARD_DECISION_V2_CONFIDENCES)[number];
export type RiskSignalV2Category = (typeof GUARD_RISK_SIGNAL_V2_CATEGORIES)[number];
export type RiskSignalV2Severity = (typeof GUARD_RISK_SIGNAL_V2_SEVERITIES)[number];
export type RiskSignalV2RedactionLevel = (typeof GUARD_RISK_SIGNAL_V2_REDACTION_LEVELS)[number];

export type RiskSignalV2 = {
  signal_id: string;
  category: RiskSignalV2Category;
  severity: RiskSignalV2Severity;
  confidence: GuardDecisionV2Confidence;
  detector: string;
  title: string;
  plain_reason: string;
  technical_detail: string | null;
  evidence_ref: string | null;
  redaction_level: RiskSignalV2RedactionLevel;
  false_positive_hint: string | null;
  advisory_id: string | null;
};

export type GuardSupplyChainScannerEvidence = {
  operation: string;
  status?: string;
  audit_status?: string;
  audit_decision?: string;
  blocked_package_count?: number;
  total_packages?: number;
  manifest_paths?: string[];
  lockfile_paths?: string[];
  package_inventory?: unknown;
  package_findings?: unknown;
};

export type PackageExecutionContextEvidence = {
  kind: "package_execution_context";
  schema_version: 2;
  portable: boolean;
  context_digest: string;
  components: Array<{ name: string; digest: string }>;
  portable_summary: string;
  non_portable_reason?: string;
  changed_components?: string[];
};

export type GuardWatchOnlyScannerEvidence = {
  source: "observe_mode_inbox";
  observed_policy_action: GuardAction;
  queued_policy_action: GuardAction;
  authoritative_action: GuardAction;
};

export type GuardScannerEvidence =
  | RiskSignalV2
  | GuardSupplyChainScannerEvidence
  | PackageExecutionContextEvidence
  | GuardWatchOnlyScannerEvidence;

export type GuardDecisionV2 = {
  /** Exact six-valued enforcement action. */
  guard_action: GuardAction;
  /** Legacy product-facing projection retained for copy compatibility. */
  action: GuardDecisionV2Action;
  reason: string;
  user_title: string;
  user_body: string;
  harness_message: string;
  dashboard_primary_detail: string;
  approval_scopes: string[];
  retry_instruction: string | null;
  package_review_cloud_reason_code?: string | null;
  signals: RiskSignalV2[];
  confidence: GuardDecisionV2Confidence;
};

export type GuardPresentationMode = "everyday" | "technical";
export type GuardPresentationSource = "default" | "local-explicit" | "migrated" | "session-preview" | "cloud-profile" | "read-error";
export type GuardResolvedPresentation = {
  value: GuardPresentationMode;
  source: GuardPresentationSource;
  explicit: boolean;
  writable: boolean;
  schema_version: number;
  revision: number;
  diagnostic: string | null;
};

export type GuardEverydayActionKind =
  | "file_read" | "file_write" | "file_delete" | "file_move" | "permission_change"
  | "process_start" | "process_stop" | "system_change" | "disk_change" | "network_read"
  | "network_send" | "download" | "download_and_execute" | "package_install" | "package_remove"
  | "package_update" | "package_script" | "git_read" | "git_local_change" | "git_history_rewrite"
  | "git_remote_change" | "secret_read" | "secret_send" | "container_change" | "cluster_change"
  | "cloud_change" | "database_read" | "database_change" | "mcp_tool" | "browser_action"
  | "prompt_submission" | "skill_install" | "extension_change" | "guard_control_change"
  | "compound_action" | "unknown_action";

export type GuardActionExplanationV1 = {
  schema_version: "guard.action-explanation.v1";
  explanation_version: string;
  renderer_version: string;
  action_identity: string;
  canonical_identity: string | null;
  catalog_digest: string | null;
  locale: string;
  kind: GuardEverydayActionKind;
  confidence: "exact" | "derived" | "limited";
  uncertainty_reasons: string[];
  everyday: {
    headline_message_id: string; headline: string;
    summary_message_id: string; summary: string;
    impact_message_id: string | null; impact: string | null;
    why_guard_intervened_message_id: string | null; why_guard_intervened: string | null;
    recommendation_message_id: string | null; recommendation: string | null;
    actor_label: string;
    targets: Array<{ kind: string; label: string; scope: string | null; sensitivity: "normal" | "private" | "secret" | "unknown" }>;
    consequences: Array<{ message_id: string; message: string; severity: "info" | "low" | "medium" | "high" | "critical"; confirmed: boolean }>;
    safer_alternatives: Array<{ message_id: string; message: string; kind: "review" | "narrow" | "preview" | "backup" | "isolate" | "cancel" | "manual" }>;
  };
  technical: {
    available: boolean; unavailable_reason: string | null; action_type: string;
    command_display: string | null; normalized_command_display: string | null;
    executable: string | null; arguments_display: string[] | null; dialect: string | null;
    transport: string | null; working_scope_display: string | null; wrappers: string[];
    segments: Array<{ executable: string | null; arguments_display: string[]; execution_context: string; pipeline_index: number }>;
    extension_ids: string[]; rule_ids: string[]; reason_codes: string[];
    policy_source: string | null; parse_confidence: string | null; proof_level: string | null;
    receipt_id: string | null; action_id: string | null;
  };
  redaction: {
    level: "none" | "summary" | "redacted"; policy_version: string;
    omitted_fields: string[]; truncated_fields: string[]; secret_like_values_removed: boolean;
  };
};

export type GuardActionEnvelope = {
  schema_version: number;
  action_id: string;
  harness: string;
  event_name: string;
  action_type: GuardActionType;
  workspace: string | null;
  workspace_hash: string | null;
  tool_name: string | null;
  command: string | null;
  prompt_excerpt: string | null;
  prompt_text?: string | null;
  target_paths: string[];
  network_hosts: string[];
  mcp_server: string | null;
  mcp_tool: string | null;
  package_manager: string | null;
  package_name: string | null;
  command_category?: string | null;
  package_intent_kind?: string | null;
  package_targets?: string[];
  /** Exact Guard action projected immediately before execution. */
  pre_execution_result?: GuardAction | null;
  /** Legacy receipt/approval projection when present. */
  policy_action?: GuardAction | null;
  script_name: string | null;
  raw_payload_redacted: Record<string, unknown>;
  /** Advisory selector only; the native context service checks its own origin. */
  native_origin_receipt?: NativeDecisionSelector;
};

export type GuardHeadlineState =
  | "setup"
  | "protected"
  | "partial"
  | "degraded"
  | "blocked"
  | "needs_decision"
  | "local_only"
  | "connected";

export type GuardApprovalRequest = {
  /** Local native snapshot projection; never a decision-capable approval row. */
  native_business_review_display_only?: boolean;
  request_id: string;
  harness: string;
  artifact_id: string;
  artifact_name: string;
  artifact_type: string;
  artifact_hash: string;
  publisher: string | null;
  policy_action: GuardAction;
  recommended_scope: DecisionScope | null;
  allowed_scopes?: DecisionScope[];
  scope_contract_version?: string | null;
  scope_contract_digest?: string | null;
  allowed_scopes_by_action?: GuardApprovalScopesByAction;
  recommended_scope_by_action?: GuardRecommendedScopesByAction;
  scope_restrictions?: string[];
  task_capability_eligibility?: GuardTaskCapabilityEligibility;
  exact_action_persistence_eligible?: boolean;
  once_only_reason?: string | null;
  risk_headline?: string;
  risk_summary?: string;
  risk_signals?: string[];
  why_now?: string;
  trigger_summary?: string;
  launch_summary?: string;
  changed_fields: string[];
  source_scope: string;
  config_path: string;
  workspace?: string | null;
  launch_target?: string | null;
  transport: string | null;
  review_command: string;
  approval_url: string;
  status: string;
  resolution_action: string | null;
  resolution_scope: string | null;
  reason: string | null;
  created_at: string;
  resolved_at: string | null;
  action_envelope_json?: GuardActionEnvelope | null;
  /** The start a held package launch would run, with credentials already masked by Core. */
  package_start?: { targets: string[]; command: string } | null;
  decision_v2_json?: GuardDecisionV2 | null;
  decision_contract_error?: string;
  action_explanation?: GuardActionExplanationV1 | null;
  fallback_cli_command?: string | null;
  raw_command_text?: string | null;
  queue_preview?: string | null;
  queue_command_category?: string | null;
  action_identity?: string | null;
  queue_group_id?: string | null;
  dedupe_count?: number;
  last_seen_at?: string | null;
  display_status?: string;
  superseded_by_request_id?: string;
  /** Explicit Core classification; absent on older daemons that only emit scanner evidence. */
  watch_only_observation?: boolean;
  scanner_evidence?: GuardScannerEvidence[];
  temporary_mcp_approval?: GuardTemporaryMcpApproval | null;
  /** The native "Block on this site" choices, when the browser call names a web origin. */
  browser_site_deny?: GuardBrowserSiteDeny | null;
  /** Core's native browser approval card. Present only when a browser driver profile classified the call. */
  browser_card?: GuardBrowserCardV1 | null;
  local_tool_approval?: GuardLocalToolApproval | null;
  /** Live daemon advice: a built-in extension permission that would let this command run automatically. */
  extension_recommendation?: GuardApprovalExtensionRecommendation;
  extension_coverage?: GuardApprovalExtensionCoverage;
  /** Upgrade advice when an affected Node.js build is why this is paused. */
  runtime_upgrade?: GuardRuntimeUpgradeAdvice;
};

export type GuardTemporaryMcpGrantTarget =
  | "exact"
  | "category"
  | "server"
  | "session-site"
  | "own-browser-session"
  | "own-browser"
  | "site-verb"
  | "site-category"
  | "site"
  | "site-group";
export type GuardTemporaryMcpGrantDuration = "once" | "15m" | "1h" | "5h" | "session" | "always";

export type GuardTemporaryMcpApproval = {
  eligible: boolean;
  server_name: string;
  server_identity_hash: string;
  category: string;
  target_label: string | null;
  /** The browser verb a durable `site-verb` allow is filed under, when one is offered. */
  verb?: string | null;
  allowed_targets: GuardTemporaryMcpGrantTarget[];
  allowed_durations: GuardTemporaryMcpGrantDuration[];
  hard_risk_exclusions: string[];
};

export type GuardBrowserSiteDenyTarget = "deny-site" | "deny-site-group";
export type GuardBrowserSiteDenyDuration = "session" | "always";

export type GuardBrowserSiteDeny = {
  /** The canonical origin a `deny-site` block names. */
  site: string;
  /** The registrable site group a `deny-site-group` block names. */
  site_group: string;
  allowed_targets: GuardBrowserSiteDenyTarget[];
  allowed_durations: GuardBrowserSiteDenyDuration[];
};

export type GuardLocalToolGrantTarget ="capability" | "version";
export type GuardLocalToolGrantDuration = "once" | "15m" | "1h" | "5h" | "version" | "always";

export type GuardLocalToolApproval = {
  eligible: boolean;
  tool_name: string;
  tool_identity_hash: string;
  capability: string;
  read_only_reason: string;
  trust_basis: "verified-files" | "package-profile";
  indefinite_allowed: boolean;
  allowed_targets: GuardLocalToolGrantTarget[];
  allowed_durations: GuardLocalToolGrantDuration[];
  hard_risk_exclusions: string[];
};

export type GuardApprovalResolutionInput = {
  requestId: string;
  action: "allow" | "block";
  scope: DecisionScope;
  workspace?: string;
  reason: string;
  approval_password?: string;
  approval_totp_code?: string;
  approval_gate_use_cooldown?: boolean;
  scope_contract_version?: string;
  scope_contract_digest?: string;
  persist_policy?: boolean;
  /** A bounded grant on an allow, or a "Block on this site" target on a block. */
  mcp_grant_target?: GuardTemporaryMcpGrantTarget | GuardBrowserSiteDenyTarget;
  mcp_grant_duration?: GuardTemporaryMcpGrantDuration;
  local_tool_grant_target?: GuardLocalToolGrantTarget;
  local_tool_grant_duration?: Exclude<GuardLocalToolGrantDuration, "once">;
};

export type GuardApprovalPageStatus = "pending" | "resolved" | "all";

export type GuardApprovalPageFilters = {
  status?: GuardApprovalPageStatus;
  harness?: string;
  search?: string;
  cursor?: string;
  limit?: number;
  includeTotals?: boolean;
};

export type GuardApprovalPage = {
  items: GuardApprovalRequest[];
  next_cursor: string | null;
  total_pending_count: number;
  total_count: number;
  status: GuardApprovalPageStatus;
};

export type GuardQueueSummary = {
  active_request_id: string | null;
  next_request_id: string | null;
  remaining_pending_count: number;
  next_selectable_request_id: string | null;
};

export type GuardQueueResolutionCopy = {
  title: string;
  body: string;
};

export const CODEX_RESUME_STATUSES = ["pending", "in_progress", "sent", "already_sent", "failed", "skipped"] as const;
export type CodexResumeStatus = (typeof CODEX_RESUME_STATUSES)[number];

export type GuardCodexResumeResult = {
  request_id: string | null;
  operation_id: string | null;
  harness: string | null;
  resolution_action: string | null;
  strategy: string | null;
  supported: boolean;
  status: CodexResumeStatus;
  thread_id: string | null;
  reason: string | null;
  message: string | null;
  last_error: string | null;
  attempt_count: number;
  created_at: string | null;
  updated_at: string | null;
  last_attempt_at: string | null;
  sent_at: string | null;
};

export type GuardQueueResolutionResult = {
  resolved: boolean;
  item: GuardApprovalRequest | null;
  resolved_request: GuardApprovalRequest | null;
  remaining_pending_count: number;
  next_selectable_request_id: string | null;
  remaining_pending_summaries: GuardApprovalRequest[];
  resolved_duplicate_ids: string[];
  resolved_scope_ids?: string[];
  resolution_summary: string;
  retry_hint: string | null;
  copy: GuardQueueResolutionCopy | null;
  codexResume?: GuardCodexResumeResult | null;
};

export type GuardRuntimeState = {
  session_id: string;
  daemon_host: string;
  daemon_port: number;
  started_at: string;
  last_heartbeat_at: string;
  approval_center_url: string;
};

export type GuardProtectionState = "protected" | "partial" | "degraded";

export type GuardProtectionCheckStatus = "pass" | "unknown" | "fail";

export type GuardProtectionCheck = {
  check_id: string;
  status: GuardProtectionCheckStatus;
  reason_code: string;
};

export type GuardProtectionAppHealth = {
  harness: string;
  state: GuardProtectionState;
  label: string;
  detail: string;
  evidence_gap: boolean;
  checks: GuardProtectionCheck[];
  reason_codes: string[];
};

export type GuardProtectionHealth = {
  schema_version: "guard.protection-health.v1";
  state: GuardProtectionState;
  label: string;
  detail: string;
  evidence_gap: boolean;
  checks: GuardProtectionCheck[];
  reason_codes: string[];
  apps: GuardProtectionAppHealth[];
};

export type GuardCloudUserProfile = {
  email: string;
  display_name: string;
  avatar_url: string;
};

export type GuardCloudPairingState = {
  state: "local_only" | "paired_waiting" | "paired_active";
  label: string;
  detail: string;
  sync_configured: boolean;
  cloud_user_profile?: GuardCloudUserProfile | null;
  workspace_id?: string | null;
  plan_id: string | null;
  plan_name?: string | null;
  plan_credits?: string | null;
  dashboard_url: string;
  inbox_url: string;
  fleet_url: string;
  connect_url: string;
};

export type GuardCloudSyncHealth = {
  state: "healthy" | "pending" | "failed" | "degraded" | "disabled" | "stale";
  label: string;
  detail: string;
  pending_events: number;
  last_synced_at: string | null;
  next_retry_after: string | null;
};

export type GuardRuntimeDevice = {
  installation_id: string;
  device_label: string;
  local_registered: boolean;
};

export type GuardConnectProof = {
  pairing_completed_at: string | null;
  first_synced_at: string | null;
  receipts_stored: number;
  inventory_items: number;
  runtime_session_id: string | null;
  runtime_session_synced_at: string | null;
};

export type GuardLatestConnectState = {
  request_id: string | null;
  status: string | null;
  milestone: string | null;
  reason: string | null;
  created_at: string | null;
  updated_at: string | null;
  expires_at: string | null;
  completed_at: string | null;
  proof: GuardConnectProof;
};

export type GuardProofStatus = GuardConnectProof & {
  state:
    | "not_connected"
    | "waiting"
    | "pending"
    | "synced"
    | "failed"
    | "expired"
    | "sync_unavailable";
  label: string;
  detail: string;
  request_id: string | null;
};

export type PackageManagerProtection = {
  path_status: "in_path" | "restart_required" | "missing_from_path";
  path_contains_shim_dir: boolean;
  restart_shell_required: boolean;
  process_path_status?: "active" | "profile_staged" | "missing";
  process_restart_required?: boolean;
  shell_profile_configured: boolean;
  shell_profile_path: string | null;
  shim_dir: string;
  supported_managers: string[];
  detected_managers?: string[];
  installed_managers: string[];
  active_managers: string[];
  missing_shims: string[];
  protected_managers: string[];
  unprotected_managers: string[];
};

export type SupplyChainBundleAdvisory = {
  advisoryId: string;
  aliases: string[];
  confidence: number;
  exploitLevel: string;
  knownExploited: boolean;
  malwareState: string;
  normalizedSeverity: string;
  recommendedFixVersion: string | null;
  sourceKey: string;
  summary: string;
  title: string;
};

export type SupplyChainBundlePackage = {
  confidence: number;
  defaultAction: string;
  ecosystem: string;
  exploitLevel: string;
  knownExploited: boolean;
  malwareState: string;
  name: string;
  namespace: string | null;
  normalizedSeverity: string;
  packageAgeState: string;
  purl: string;
  reachability: string;
  recommendedFixVersion: string | null;
  relatedAdvisoryIds: string[];
  riskScore: number;
  sourceIntegrityState: string;
  version: string;
};

export type SupplyChainBundle = {
  bundleVersion: string;
  expiresAt: string;
  feedSnapshotHash: string;
  generatedAt: string;
  keyId: string;
  policyHash: string;
  scoringVersion: string;
  advisories: SupplyChainBundleAdvisory[];
  packages: SupplyChainBundlePackage[];
  policyRules: unknown[];
  cached_at?: string;
};

export type SupplyChainSnapshot = {
  package_manager_protection: PackageManagerProtection;
};

export type GuardCloudCommandPending = {
  id: string;
  operation: string;
  issuer: string;
  expiresAt: string;
  approveCommand: string;
};

export type GuardCloudCommandCapability = {
  enabled: boolean;
  capability_valid?: boolean;
  reason: string | null;
  issuer: string | null;
  issued_at?: string | null;
  expires_at: string | null;
  device_id?: string | null;
  workspace_id?: string | null;
  operations: string[];
  pending_commands: GuardCloudCommandPending[];
  enable_command: string;
  revoke_command: string;
};

export type GuardOperatorHealthState = "healthy" | "backlogged" | "saturated" | "store-contended";

export type GuardOperatorHealth = {
  state: GuardOperatorHealthState;
  cause: string;
  automatic_recovery: string;
  repairable: boolean;
  queue_depth: number;
  queue_limit: number;
  oldest_wait_ms: number;
  workers_busy: number;
  workers_ready: number;
  workers_configured: number;
};

export type GuardRuntimeSnapshot = {
  generated_at: string;
  approval_center_url: string | null;
  runtime_state: GuardRuntimeState | null;
  protection_health?: GuardProtectionHealth;
  device: GuardRuntimeDevice;
  latest_connect_state: GuardLatestConnectState | null;
  proof_status: GuardProofStatus;
  pending_count: number;
  receipt_count: number;
  headline_state: GuardHeadlineState;
  headline_label: string;
  headline_detail: string;
  thread_count?: number;
  cloud_user_profile?: GuardCloudUserProfile | null;
  cloud_workspace_id?: string | null;
  oauth_storage_health?: { configured: boolean; state: "healthy" | "degraded" | "not_configured" };
  sync_configured: boolean;
  cloud_state: "local_only" | "paired_waiting" | "paired_active";
  cloud_state_label: string;
  cloud_state_detail: string;
  cloud_policy_bundle_hash?: string | null;
  cloud_policy_bundle_version?: string | null;
  cloud_policy_rollout_state?: string | null;
  cloud_policy_sync_error?: string | null;
  cloud_policy_last_ack_at?: string | null;
  cloud_pairing_state: GuardCloudPairingState;
  cloud_sync_health: GuardCloudSyncHealth;
  dashboard_url: string;
  inbox_url: string;
  fleet_url: string;
  connect_url: string;
  items: GuardApprovalRequest[];
  queue_summary?: GuardQueueSummary;
  latest_receipts: GuardReceipt[];
  managed_installs?: GuardManagedInstall[];
  inventory?: GuardInventoryItem[];
  cloud_command_capability?: GuardCloudCommandCapability;
  operator_health?: GuardOperatorHealth;
  security_level?: "balanced" | "strict" | "custom";
  protection_posture?: "protected" | "extra_careful" | "watch";
  harness_postures?: Record<string, GuardProtectionPostureValue>;
  harnesses_in_watch?: string[];
  protection_capabilities?: GuardProtectionCapability[];
  supply_chain?: SupplyChainSnapshot;
};

export type GuardReceipt = {
  receipt_id: string;
  harness: string;
  artifact_id: string;
  artifact_hash: string;
  policy_decision: GuardAction;
  capabilities_summary: string;
  changed_capabilities: string[];
  provenance_summary: string;
  user_override: string | null;
  artifact_name?: string | null;
  artifact_type?: string | null;
  source_scope: string | null;
  timestamp: string;
  diff_summary?: string | null;
  scanner_evidence?: GuardScannerEvidence[];
  action_envelope_json?: GuardActionEnvelope | null;
  raw_command_text?: string | null;
  action_explanation?: GuardActionExplanationV1 | null;
  decision_contract_error?: string;
};

export type ReceiptScannerEvidence = NonNullable<GuardReceipt["scanner_evidence"]>[number];

function isScannerEvidenceRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

export function isRiskSignalEvidence(signal: ReceiptScannerEvidence): signal is RiskSignalV2 {
  return isScannerEvidenceRecord(signal) && typeof signal.signal_id === "string";
}

export function isSupplyChainScannerEvidence(
  value: ReceiptScannerEvidence,
): value is GuardSupplyChainScannerEvidence {
  return isScannerEvidenceRecord(value) && typeof value.operation === "string";
}

export function isSupplyChainAuditEvidence(
  value: ReceiptScannerEvidence,
): value is GuardSupplyChainScannerEvidence & { operation: "audit" } {
  return isSupplyChainScannerEvidence(value) && value.operation === "audit";
}

export function isPackageExecutionContextEvidence(
  value: GuardScannerEvidence,
): value is PackageExecutionContextEvidence {
  return (
    isScannerEvidenceRecord(value) &&
    value.kind === "package_execution_context" &&
    value.schema_version === 2 &&
    typeof value.portable === "boolean" &&
    typeof value.context_digest === "string"
  );
}

export type GuardReceiptAnalyticsBucket = {
  date_key: string;
  label: string;
  allowed: number;
  blocked: number;
  reviewed: number;
};

export type GuardReceiptDailyActivity = {
  date_key: string;
  total: number;
};

export type GuardReceiptHarnessStat = {
  harness: string;
  total: number;
  allowed: number;
  blocked: number;
};

export type GuardReceiptArtifactStat = {
  name: string;
  total: number;
  allowed: number;
  blocked: number;
};

export type GuardReceiptAnalytics = {
  total: number;
  allowed: number;
  blocked: number;
  reviewed: number;
  first_activity_at: string | null;
  last_activity_at: string | null;
  active_day_streak: number;
  peak_day_total: number;
  daily_activity: GuardReceiptDailyActivity[];
  trend_buckets: GuardReceiptAnalyticsBucket[];
  by_harness: GuardReceiptHarnessStat[];
  top_artifacts: GuardReceiptArtifactStat[];
  loaded_sample_limit: number;
};

export type GuardInsightsShareResult = {
  slug: string;
  publicUrl: string;
  ogImageUrl: string;
  expiresAt: string;
};

export type GuardInsightsShareHeatmapCell = {
  date: string;
  level: 0 | 1 | 2 | 3 | 4;
};

export type GuardInsightsShareOverviewStats = {
  pending: number;
  apps: number;
  recorded: number;
};

export type GuardArtifactDiff = {
  artifact_id: string;
  harness: string;
  changed_fields: string[];
  previous_hash: string | null;
  current_hash: string;
  recorded_at: string;
};

export type GuardPolicyDecision = {
  decision_id?: number;
  harness: string;
  scope: DecisionScope;
  artifact_id: string | null;
  artifact_hash?: string | null;
  workspace: string | null;
  publisher: string | null;
  action: string;
  reason: string | null;
  source: string;
  updated_at: string;
  source_receipt_id?: string | null;
  remembered_command?: string | null;
  remembered_context?: string | null;
  workspace_label?: string | null;
  source_scope_path?: string | null;
  extension_id?: string | null;
  permission_id?: string | null;
  authority_mode?: "personal-shared" | "workspace-shared" | "managed-restrictive" | null;
  cloud_workspace_label?: string | null;
};

export const GUARD_CLOUD_EXCEPTION_ACK_STATUSES = [
  "pending",
  "synced",
  "failed",
  "offline",
] as const;

export type GuardCloudExceptionAckStatus = (typeof GUARD_CLOUD_EXCEPTION_ACK_STATUSES)[number];

export const GUARD_CLOUD_EXCEPTION_EFFECTS = ["allow"] as const;

export type GuardCloudExceptionEffect = (typeof GUARD_CLOUD_EXCEPTION_EFFECTS)[number];

export type GuardCloudExceptionScope = DecisionScope | "global";

export type GuardCloudException = {
  id: string;
  effect: GuardCloudExceptionEffect;
  scope: GuardCloudExceptionScope;
  harness: string | null;
  owner: string;
  approver: string | null;
  expiry: string;
  expires_at?: string;
  artifact_id?: string | null;
  publisher?: string | null;
  source_receipt_id: string | null;
  bundle_hash: string | null;
  ack_status: GuardCloudExceptionAckStatus | null;
  last_used_at: string | null;
  rejection_reason: string | null;
  provenance?: "receipt-sync" | "policy-bundle";
};


export type GuardManagedInstall = {
  harness: string;
  active: boolean;
  workspace: string | null;
  manifest: Record<string, unknown>;
  updated_at: string;
};

export type GuardHarnessAction = "install" | "verify" | "repair" | "uninstall";

export type GuardHarnessSetupStep = {
  step_id: string;
  title: string;
  body: string;
  command: string[];
  writes_config: boolean;
  requires_confirmation: boolean;
};

export type GuardHarnessCoverage = {
  native_hooks: boolean;
  browser_fallback: boolean;
  mcp_proxy: boolean;
  prompt_hooks: boolean;
  blind_spots: string[];
};

export type GuardHarnessSetupContract = {
  harness: string;
  display_name: string;
  install_aliases: string[];
  setup_steps: GuardHarnessSetupStep[];
  verify_steps: GuardHarnessSetupStep[];
  repair_steps: GuardHarnessSetupStep[];
  coverage: GuardHarnessCoverage;
};

export type GuardHarnessVerification = {
  checked: boolean;
  writes_config: boolean;
  installed: boolean;
  command_available: boolean;
  config_paths: string[];
  artifact_count: number;
  warnings: string[];
  steps: GuardHarnessSetupStep[];
};

export type GuardHarnessActionResult = {
  harness: string;
  action?: GuardHarnessAction;
  dry_run?: boolean;
  safe?: boolean;
  contract?: GuardHarnessSetupContract;
  steps?: GuardHarnessSetupStep[];
  workspace?: string | null;
  verification?: GuardHarnessVerification;
  managed_install?: GuardManagedInstall;
  managed_installs?: GuardManagedInstall[];
  auto_detected?: boolean;
  confirmation_phrase?: string;
  confirm_command?: string;
};

export type GuardHarnessActionErrorPayload = {
  error: string;
  message?: string;
  harness?: string;
  operation?: string;
  confirmation_phrase?: string;
  confirm_command?: string;
  retryable?: boolean;
};

export type GuardInventoryItem = {
  artifact_id: string;
  harness: string;
  artifact_name: string;
  artifact_type: string;
  source_scope: string;
  config_path: string;
  publisher: string | null;
  origin_url: string | null;
  launch_command: string | null;
  transport: string | null;
  first_seen_at: string;
  last_seen_at: string;
  last_changed_at: string | null;
  last_approved_at: string | null;
  removed_at: string | null;
  present: boolean;
  last_policy_action: GuardAction;
  artifact_hash: string;
  decision_contract_error?: string;
};

export type GuardApprovalGatePublicConfig = {
  enabled: boolean;
  configured: boolean;
  cooldown_seconds: number;
  cooldown_active: boolean;
  cooldown_expires_at: string | null;
  locked_until: string | null;
  fail_closed: boolean;
  strict_all_decisions: boolean;
  totp_enabled?: boolean;
  totp_pending?: boolean; totp_recent_satisfied?: boolean;
  pulse_enabled?: boolean;
  pulse_cooldown_seconds?: number;
  /** Whether the YID app shows the agent's command. Off unless the user opted in. */
  pulse_show_command?: boolean;
};

export type GuardProtectionPostureValue = "protected" | "extra_careful" | "watch";

/** Merge-patch for per-app postures: `null` clears the override (inherit). */
export type GuardHarnessPosturePatch = Record<string, GuardProtectionPostureValue | null>;

export type GuardContextAssistanceConfig = {
  schema_version: 1;
  enabled: boolean;
  runtime_id: string;
  resource_profile: "low_memory" | "balanced" | "custom";
  features: { review_briefs: boolean; agent_context: boolean; shared_agents: boolean; execution_context?: boolean };
  sources: {
    native_policy_facts: boolean;
    sanitized_receipt_facts: boolean;
    workspace_documents: boolean;
    source_set_id: string;
  };
  storage: { mode: "memory" | "sqlite"; retention_hours: number };
  limits: {
    context_tokens: number;
    reserve_tokens: number;
    max_active_workspaces: number;
    idle_shutdown_seconds: number;
  };
};

export type GuardSettings = {
  network_alpha_eligible?: boolean;
  experimental_agent_networks_enabled?: boolean;
  mode: "observe" | "prompt" | "enforce";
  presentation_mode: GuardPresentationMode;
  presentation_mode_explicit: boolean;
  presentation_schema_version: number;
  presentation_revision: number;
  presentation?: GuardResolvedPresentation;
  presentation_diagnostic?: string | null;
  protection_posture?: "protected" | "extra_careful" | "watch";
  protection_posture_explicit?: boolean;
  watch_auto_revert_hours?: number;
  /** Per-app overrides only; an app with no entry inherits `protection_posture`. */
  harness_postures?: Record<string, GuardProtectionPostureValue>;
  harness_watch_entered_at?: Record<string, string>;
  /** Apps whose prompts CIGAR leaves alone; an app with no entry follows CIGAR. */
  harness_cigar?: Record<string, "off">;
  /** Read-only: the posture each known app actually runs under. */
  harness_postures_effective?: Record<string, GuardProtectionPostureValue>;
  /** Read-only: true when managed policy blocks local Watch/Protected app overrides. */
  harness_postures_locked?: boolean;
  /** Draft-only: apps whose Watch timer should restart on the next save. Never sent as-is. */
  harness_watch_restart?: string[];
  security_level: "relaxed" | "gentle" | "balanced" | "strict" | "custom";
  default_action: string;
  unknown_publisher_action: string;
  changed_hash_action: string;
  new_network_domain_action: string;
  subprocess_action: string;
  risk_actions: Record<string, string>;
  risk_action_overrides: Record<string, string>;
  harness_risk_actions: Record<string, Record<string, string>>;
  approval_wait_timeout_seconds: number;
  approval_surface_policy: string;
  blocked_request_mode?: "safe-alternative" | "ask";
  approval_browser_delay_seconds: number;
  approval_browser_immediate_severity: RiskSignalV2Severity;
  /** Browser approvals one session may ask for in ten minutes. Absent while the default applies. */
  browser_ask_cap?: number;
  /** Stricter browser rules. Absent while the default applies: true for the last one, false for the others. */
  browser_pinned_drivers_only?: boolean;
  browser_high_stakes_always_ask?: boolean;
  browser_relay_required?: boolean;
  browser_site_bound_passwords?: boolean;
  browser_own_browser_allowed?: boolean;
  telemetry: boolean;
  sync: boolean;
  receipt_redaction_level: "full" | "partial" | "none";
  billing: boolean;
  /** Requested preferences only; runtime readiness is a separate capability. */
  context_assistance?: GuardContextAssistanceConfig | null;
  /** Read-only local intent; absence means an older native core cannot provide it. */
  context_assistance_requested?: GuardContextAssistanceConfig | null;
  /** Read-only, content-free native configuration diagnostic. */
  context_assistance_diagnostic?: string | null;
  /** Read-only: whether CIGAR adds context after validation and managed policy. Absent on older cores. */
  context_assistance_effective_ready?: boolean;
  /** Apps whose prompts can take CIGAR's context in this Guard home. */
  cigar_apps?: string[];
  update_channel?: "stable" | "alpha";
  approval_gate?: GuardApprovalGatePublicConfig;
  managed_locked_settings?: string[];
};

export type GuardProtectionCapability = {
  harness: string;
  display_name: string;
  can_pre_block: boolean;
  can_ask_inline: boolean;
  has_native_remember: boolean;
  fail_open_on_hook_failure: boolean;
  can_pre_block_limited: boolean;
  honesty_sentence: string;
  limited: boolean;
};

export type GuardSettingsPayload = {
  guard_home: string;
  config_path: string;
  settings: GuardSettings;
  protection_capabilities?: GuardProtectionCapability[];
};

/** Pulse enrollment can commit even when the settings view cannot be built. */
export type GuardPulseSettingsPayload = GuardSettingsPayload | { approval_gate: GuardApprovalGatePublicConfig };
export type GuardPulseConfirmation = GuardPulseSettingsPayload & { pulse_recovery_code: string };

export type GuardNotificationSetupResult = {
  platform: string;
  supported: boolean;
  preview_sent: boolean;
  settings_opened: boolean;
  settings_url: string | null;
  already_prompted: boolean;
  notifier_path: string | null;
  guidance: string | null;
};

export type GuardSettingsExport = {
  schema_version: 1;
  privacy_warning: string;
  settings: GuardSettings;
};

export const PACKAGE_FIREWALL_ACTION_TYPES = ["install", "repair", "test", "remove"] as const;
export type PackageFirewallActionType = (typeof PACKAGE_FIREWALL_ACTION_TYPES)[number];
export const PACKAGE_FIREWALL_GLOBAL_ACTION_TYPES = ["audit", "sync"] as const;
export type PackageFirewallGlobalActionType = (typeof PACKAGE_FIREWALL_GLOBAL_ACTION_TYPES)[number];

export type PackageFirewallActionState =
  | "available"
  | "connect_required"
  | "paid_required"
  | "reconnect_required"
  | "pending"
  | "disabled";

export type PackageFirewallEntitlement = {
  allowed: boolean;
  reason: string;
  tier: string;
  upgrade_cta: string | null;
  upgrade_url: string | null;
};

export type PackageShimEntry = {
  active: boolean;
  activation_state: "protected" | "restart_required" | "repair_required" | "uninstalled";
  detected: boolean;
  installed: boolean;
  integrity: string;
  last_intercept_proof_at: string | null;
  manager: string;
  path_broken: boolean;
  path_index: number | null;
  path_summary: string | null;
  real_binary_found: boolean;
  real_binary_path: string | null;
  real_binary_path_index: number | null;
  shim_path: string | null;
  tested: boolean;
};

export type PackageFirewallReceipt = {
  id: string;
  operation: string;
  status: string;
  timestamp: string;
};

export type PackageFirewallCliFallback = {
  connect?: string;
  install?: string;
  status?: string;
  remove?: string;
};

export type PackageFirewallConnectFlow = {
  state: "idle" | "starting" | "running" | "failed";
  title: string;
  detail: string;
  action_label: string;
  connect_url: string;
  authorize_url: string | null;
  browser_opened: boolean | null;
  request_id: string | null;
  poll_after_ms: number | null;
};

export type GuardCloudConnectFlow = PackageFirewallConnectFlow;

export type GuardCloudConnectStatusResponse = {
  connect_required: boolean;
  connect_flow: GuardCloudConnectFlow | null;
};

export type PackageFirewallStatusResponse = {
  operation: string;
  status: string;
  supported_managers: string[];
  detected_managers: string[];
  last_audit_proof_at: string | null;
  audit_workspace_dir?: string | null;
  protection: PackageManagerProtection | null;
  package_shims: PackageShimEntry[];
  entitlement: PackageFirewallEntitlement;
  actions: Partial<Record<PackageFirewallActionType | PackageFirewallGlobalActionType, PackageFirewallActionState>>;
  cli_fallback: PackageFirewallCliFallback | null;
  connect_flow: PackageFirewallConnectFlow | null;
};

export type PackageFirewallActionResponse = {
  operation: string;
  status: string;
  result: string;
  result_detail: Record<string, unknown>;
  receipt: PackageFirewallReceipt | null;
  entitlement: PackageFirewallEntitlement;
};

export type {
  SupplyChainRepairRemainingStep,
  SupplyChainRepairResult,
  SupplyChainRepairStepFailure,
} from "./supply-chain-repair-types";

export type SupplyChainAuditDecision = "allow" | "monitor" | "warn" | "ask" | "block";

export type SupplyChainAuditSeverity = "critical" | "high" | "medium" | "low" | "unknown";

export type SupplyChainAuditFindingReason = {
  code: string;
  message: string;
  severity: SupplyChainAuditSeverity;
};

export type SupplyChainAuditFinding = {
  id: string;
  packageName: string;
  ecosystem: string;
  namespace: string | null;
  decision: SupplyChainAuditDecision;
  severity: SupplyChainAuditSeverity;
  reasons: SupplyChainAuditFindingReason[];
  advisoryAliases: string[];
  status: string | null;
};

export type SupplyChainAuditInventory = {
  totalPackages: number;
  directPackageCount: number;
  transitivePackageCount: number;
  sbomPackageCount: number;
};

export type SupplyChainAuditSnapshot = {
  generatedAt: string;
  source: string | null;
  decision: SupplyChainAuditDecision;
  inventory: SupplyChainAuditInventory;
  packages: SupplyChainAuditFinding[];
  findings: SupplyChainAuditFinding[];
  manifestPaths: string[];
  lockfilePaths: string[];
  receiptId: string | null;
};

export type PackageWorkbenchSortKey = "severity" | "package" | "ecosystem" | "decision";

export type PackageWorkbenchFilters = {
  ecosystem: string;
  decision: SupplyChainAuditDecision | "all";
  severity: SupplyChainAuditSeverity | "all";
  search: string;
};

export type GuardUpdateVersionCheck = {
  source: string;
  status: string;
  current_version: string | null;
  latest_version: string | null;
  update_available: boolean | null;
};

export type GuardUpdateStatus = {
  current_version: string;
  latest_version: string | null;
  installer: string;
  version_check: GuardUpdateVersionCheck;
  auto_updatable: boolean;
  update_available: boolean;
  blocked_reason: string | null;
  recovery_reinstall_available?: boolean;
  recovery_reinstall_command?: string;
  update_in_progress?: boolean;
  update_suppressed?: boolean;
  retry_command?: string;
  update_attempt_message?: string;
  update_attempt_started_at?: string;
  release_channel: "stable" | "alpha";
  update_mode: "automatic" | "ask" | "off";
};

export type GuardUpdateReconnectOptions = {
  expectedPreviousVersion?: string | null;
  expectedLatestVersion?: string | null;
  sawUpdateInProgress?: boolean;
  scheduledStartedAt?: string;
  authorization?: GuardDaemonReconnectAuthorization | null;
};

export type GuardDaemonReconnectAuthorization = {
  protocolVersion: 1;
  reconnectId: string;
  verifier: string;
  surface: "dashboard";
  issuedAtMs: number;
  expiresAtMs: number;
  installationId: string;
  guardHomeId: string;
};

export type GuardUpdateScheduleResult = {
  scheduled: boolean;
  started_at?: string;
  message?: string;
  error?: string;
};

export type GuardUpdatePhase = "idle" | "checking" | "updating" | "reconnecting" | "error";

/** `BrowserCardV1`: Core's approval card for one browser action. It never carries typed text. */
export type GuardBrowserVerbV1 =
  | "navigate"
  | "read"
  | "click"
  | "type"
  | "key"
  | "select"
  | "scroll"
  | "screenshot"
  | "upload"
  | "download"
  | "evaluate"
  | "cookie_read"
  | "cookie_write"
  | "storage_read"
  | "storage_write"
  | "intercept"
  | "permission"
  | "tab_control"
  | "attach"
  | "extension_manage"
  | "profile_manage"
  | "authenticator_manage"
  | "app_install"
  | "record"
  | "emulate"
  | "delegate"
  | "delegate_read"
  | "other";

/** `BrowserStepKindV1`: a high-stakes step that gets its own card even on a granted site. */
export type GuardBrowserStepKindV1 =
  | "pay"
  | "delete"
  | "send"
  | "sign_in"
  | "grant_access"
  | "security_setting"
  | "install";

/** `BrowserPlaceV1`: where the browser runs. */
export type GuardBrowserPlaceV1 = "this_computer" | "provider";

export type GuardBrowserSurfaceV1 =
  | "cookies"
  | "storage"
  | "auth_headers"
  | "cdp"
  | "script_eval"
  | "upload"
  | "download"
  | "clipboard"
  | "network_intercept"
  | "password_field";

export type GuardBrowserProfileLineV1 = "shared" | "dedicated" | "isolated" | "remote-debugging" | "unknown";

/** One provider finding row on a browser card. Every text field comes from Guard's compiled manifest. */
export type GuardBrowserProviderFindingV1 = {
  provider_id: string;
  provider_name: string;
  capability: string;
  verdict: "ok" | "caution" | "danger" | "unknown";
  state: "fresh" | "stale" | "unavailable" | "rate_limited" | "key_invalid" | "disabled";
  reason_labels: string[];
  observed_at_ms: number;
  sponsored: boolean;
  /** "Stop asking for this reason" offers (BP-T177); Core sends them only on a fresh row. */
  quiet_offers: GuardBrowserQuietOfferV1[];
};

/** One reason the person may stop being asked about. The label is manifest text. */
export type GuardBrowserQuietOfferV1 = {
  reason_code: string;
  reason_label: string;
};

export type GuardBrowserSiteAddressFlagV1 =
  | "international"
  | "mixed_script"
  | "ip_address"
  | "local_network"
  | "right_to_left_override"
  | "sign_in_details";

/** An address that is not an ordinary web page. */
export type GuardBrowserAddressClassV1 = "local_file" | "inline_data" | "script" | "browser_settings";

export type GuardBrowserCardStepV1 = {
  kind: GuardBrowserStepKindV1;
  /** The name the agent gave the element. The agent writes it, so the card quotes it as theirs. */
  agent_named: string | null;
};

/** One file an upload sends. `strict` marks a secret-shaped file or one outside the workspace. */
export type GuardBrowserCardFileV1 = {
  name: string;
  size?: number;
  strict?: "secret_shaped" | "outside_workspace";
};

export type GuardBrowserScriptTouchV1 = "cookies" | "storage" | "request" | "form_submit" | "file_input" | "clipboard";

export type GuardBrowserPermissionV1 =
  | "camera"
  | "microphone"
  | "screen_capture"
  | "usb"
  | "serial"
  | "hid"
  | "bluetooth"
  | "location"
  | "notifications"
  | "clipboard_read"
  | "clipboard_write"
  | "other";

/** What a script, a permission call or a sign-in file names (BPN-T083 to BPN-T085). */
export type GuardBrowserCallFactsV1 = {
  /** Present for every script; empty when Core's scan found no name it knows. */
  script_touches?: GuardBrowserScriptTouchV1[];
  /** Core named something this dashboard has no word for. */
  script_unlisted?: boolean;
  /** Core stored only part of the script, so its scan did not read the rest. */
  script_partial?: boolean;
  permissions?: GuardBrowserPermissionV1[];
  sign_in_file?: { use: "save" | "load"; file?: GuardBrowserCardFileV1; sites?: number };
  /** A tool the page itself offers. The page wrote its name, so the name is only a claim. */
  page_tool?: { name?: string };
};

export type GuardBrowserSecretKindV1 = "password" | "one_time_code" | "payment" | "sign_in_details";

/** A secret the step types or sends. The card names it and never holds it (BPN-T075). */
export type GuardBrowserCardSecretV1 = {
  kind: GuardBrowserSecretKindV1;
  /** Names of the saved secrets Guard would type. */
  saved: string[];
  /** Guard has no earlier approval of this kind of secret on this site. */
  first_here: boolean;
};

export type GuardBrowserCardV1 = {
  headline: string;
  verb: GuardBrowserVerbV1;
  site: {
    origin: string | null;
    first_visit_in_task: boolean;
    left_granted_site: boolean;
    /** The registrable domain when it is shorter than the host; absent otherwise. */
    registrable_domain?: string | null;
    address_flags?: GuardBrowserSiteAddressFlagV1[];
    /** The known site this one imitates; absent when it imitates none. */
    looks_like?: string | null;
    /** The kind of address when it is not an ordinary web page; absent for a web page. */
    address_class?: GuardBrowserAddressClassV1 | null;
    /** The page address with query values redacted, when it says more than the origin. */
    address?: string | null;
  };
  profile_line: GuardBrowserProfileLineV1;
  detail: {
    element_preview: string | null;
    input_kind: "text" | "key" | "file" | "script" | "instruction" | null;
    input_length: number | null;
    input_masked: boolean;
    /** Files an upload sends, listed by Core (BPN-T064): workspace-relative name, size, strict mark. */
    files?: GuardBrowserCardFileV1[];
    more_files?: number;
    more_strict_files?: number;
    /** What the call's own arguments name; absent when they name nothing. */
    facts?: GuardBrowserCallFactsV1;
  };
  risk_chips: GuardBrowserSurfaceV1[];
  provider_findings: GuardBrowserProviderFindingV1[];
  /** Provider rows Core left off the card (at most three are shown), rendered as "N more". */
  more_provider_findings?: number;
  choices: string[];
  steps: string[];
  /** The high-stakes step this card asks about, or null for a routine step. */
  step?: GuardBrowserCardStepV1 | null;
  /** The secret this step types or sends, or null when it moves none. */
  secret?: GuardBrowserCardSecretV1 | null;
  /** What happens if the person allows the step, and what Guard still checks later. */
  if_you_allow?: string | null;
  /** The Always allow button, naming what the saved answer covers. */
  always_allow_label?: string | null;
  /** The person's last request, masked and shortened by Core. Absent when the agent tool passes none. */
  user_request?: string | null;
  /** The setup carries a value that turns off the browser's own permission prompt. */
  skips_browser_prompt?: boolean;
  /** Who runs the browser, when it does not run on this computer. */
  runs_at?: string | null;
  /** What Guard cannot see about a step that names no page, in Core's words. */
  site_unseen?: string | null;
};
