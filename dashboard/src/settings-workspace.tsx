import { useCallback, useEffect, useRef, useState, type ChangeEvent, type ReactNode } from "react";
import {
  HiMiniShieldCheck,
  HiMiniCheckCircle,
  HiMiniExclamationTriangle,
  HiMiniBellAlert,
  HiMiniChevronDown,
  HiMiniMagnifyingGlass,
  HiMiniXMark,
  HiMiniBeaker,
} from "react-icons/hi2";

import {
  ActionButton,
  Badge,
  EmptyState,
  SectionLabel,
  Tag,
} from "./approval-center-primitives";
import {
  clearEvidence,
  clearReviewQueue,
  disableApprovalGateTotp,
  enrollApprovalGateTotp,
  exportDiagnostics,
  exportSettings,
  fetchRuntimeSnapshot,
  fetchSettings,
  guardAwareHref,
  importSettings,
  resetSettings,
  type ApprovalGateWriteProof,
  type GuardApprovalGateTotpEnrollment,
  type GuardSettingsUpdate,
  updateSettings,
  clearPolicy,
  repairApprovalCenter,
  setupDesktopNotifications,
  verifyApprovalGateTotp,
  revokeApprovalGateCooldown,
} from "./guard-api";
import { commitDashboardLocation } from "./dashboard-location";
import { navigateFromAnchor } from "./shell-navigation-link";
import { approvalGateCooldownLabel } from "./approval-gate-utils";
import { GuardHookRemovalPanel } from "./guard-hook-removal-panel";
import { GuardRepairControl } from "./guard-repair-control";
import { humanizeList } from "./approval-center-utils";
import { resolveProtectionLevelCopy } from "./runtime-overview";
import { RISK_CONTROL_CONSEQUENCES, filterSettingsBySearch } from "./apps/app-catalog";
import { WorkspacePageHeader } from "./workspace-page-header";
import { ProtectionPosturePanel } from "./protection-posture-panel";
import { WatchProtectionBanner } from "./watch-protection-banner";
import { HarnessPostureManager, HarnessPostureSummaryCard } from "./harness-posture-card";
import {
  clearHarnessWatchOverrides,
  normalizeHarnessPostures,
  settingsWatchBannerModel,
  withHarnessPosturePatch,
} from "./harness-posture-ui";
import {
  deriveProtectionPosture,
  isProtectionPosture,
  PROTECTION_POSTURE_COPY,
  type ProtectionPosture,
} from "./protection-posture-copy";
import { useFocusTrap } from "./use-focus-trap";
import { useConfirmDialog } from "./confirm-dialog";
export {
  buildTotpQrImageOptions,
  formatTotpEnrollmentExpiry,
  formatTotpManualKey,
  TotpEnrollmentQrPanel,
} from "./totp-enrollment-qr-panel";
import { TotpEnrollmentQrPanel } from "./totp-enrollment-qr-panel";
import { PulseSettingsPanel } from "./pulse-settings-panel";
import {
  SettingsSaveProofModal,
  resolveSettingsSaveProofKind,
  resolveSettingsSaveProofModalCopy,
  requiresSettingsSaveProof,
  type SettingsSaveProofCredentials,
  type SettingsSaveProofMode,
} from "./settings-save-proof-modal";
import type {
  GuardApprovalGatePublicConfig,
  GuardContextAssistanceConfig,
  GuardNotificationSetupResult,
  GuardRuntimeSnapshot,
  GuardProtectionCapability,
  GuardSettings,
  GuardSettingsExport,
  GuardSettingsPayload,
  GuardPulseSettingsPayload,
} from "./guard-types";
import { SettingsSectionShell } from "./settings/settings-section-shell";
import { SettingsFormSection, SettingsSelectRow, SettingsToggleRow } from "./settings/settings-row-primitives";
import { isLocalSettingsTabKey, type LocalSettingsTabKey } from "./settings/settings-ia";
import { ApprovalPasswordSection } from "./settings/approval-password-copy";
import { CloudReviewSettings } from "./settings/cloud-review-settings";
import { BrowserSettings } from "./settings/browser-settings";
import { wholeNumber } from "./settings/whole-number";
import { CloudActionsSettings } from "./settings/cloud-actions-settings";
import { ContextAssistanceSettings } from "./context-assistance/settings-panel";
import { ContextDataRepairPanel } from "./context-assistance/data-repair-panel";
import { settingsWithContextOff } from "./context-assistance/settings-model";
import { withCigarSelection } from "./context-assistance/selection-settings";
export { resolveApprovalPasswordSectionCopy } from "./settings/approval-password-copy";
import {
  applyPresentationMode,
  buildSettingsUpdatePayload,
  isPresentationOnlyChange,
  normalizePresentationSettings,
  parsePresentationMode,
  presentationModeOptions,
  presentationModeStatus,
  presentationOnlySavePayload,
  resolveSettingsPresentation,
} from "./settings-presentation";
export {
  buildSettingsUpdatePayload,
  isPresentationOnlyChange,
  presentationOnlySavePayload,
  resolveSettingsPresentation,
} from "./settings-presentation";

export const resolveSecurityLevelDescription = resolveProtectionLevelCopy;

type SettingsSaveScope = "all" | "approval-gate";

export function resolveInitialSettingsTab(search: string): LocalSettingsTabKey {
  const section = new URLSearchParams(search).get("section");
  return section !== null && isLocalSettingsTabKey(section) ? section : "protection";
}

export function resolveSecurityLevelCardDescription(level: "relaxed" | "balanced" | "strict" | "custom"): string {
  if (level === "relaxed") return "Warn on dangerous actions. Most safe actions run without a prompt.";
  if (level === "balanced") return "Ask before secret access, hidden execution, exfiltration, and destructive actions.";
  if (level === "strict") return "Ask more often, including new network destinations.";
  return "Use the exact choices below for this machine and connected apps.";
}

export function resolveFineTuningSectionDescription(
  securityLevel: GuardSettings["security_level"],
): string {
  if (securityLevel === "custom") {
    return "Using custom rules on top of this machine's protection posture.";
  }
  const postureLabel = securityLevel === "strict" ? "Extra careful" : "Protected";
  return `These rules follow ${postureLabel}. Switch to Custom to change how Guard handles each action type.`;
}

export function isFineTuningEditable(securityLevel: GuardSettings["security_level"]): boolean {
  return securityLevel === "custom";
}

const REPAIR_APPROVAL_CENTER_LABELS: Record<string, string> = {
  locator: "stale approval link",
  daemon_state: "stale service record",
  daemon_process: "unresponsive background service",
  daemon_discovery_key: "invalid discovery key",
};

export function resolveRepairApprovalCenterMessage(cleared: string[]): string {
  if (cleared.length === 0) {
    return "Nothing needed repair. The approval center is already reachable from this dashboard.";
  }
  const labels = cleared.map((code) => REPAIR_APPROVAL_CENTER_LABELS[code] ?? code);
  return `Approval center repaired: cleared ${humanizeList(labels)}. Approval links reconnect the next time a hook reaches Guard.`;
}

export function buildClearPolicyPayload(all: boolean): { harness?: string; all?: boolean } {
  return { all };
}

export function buildClearReviewQueuePayload(input: {
  approvalPassword?: string;
  approvalTotpCode?: string;
}): {
  status: "pending";
  approval_password?: string;
  approval_totp_code?: string;
} {
  return {
    status: "pending",
    ...(input.approvalPassword ? { approval_password: input.approvalPassword } : {}),
    ...(input.approvalTotpCode ? { approval_totp_code: input.approvalTotpCode } : {}),
  };
}

export function buildApprovalGateWriteProof(
  credentials?: Pick<SettingsSaveProofCredentials, "currentPassword" | "totpCode">,
): ApprovalGateWriteProof {
  const approvalPassword = credentials?.currentPassword?.trim() ?? "";
  const approvalTotpCode = credentials?.totpCode?.trim() ?? "";
  return {
    ...(approvalPassword.length > 0 ? { approval_password: approvalPassword } : {}),
    ...(approvalTotpCode.length > 0 ? { approval_totp_code: approvalTotpCode } : {}),
  };
}

export type TotpSetupStep = "confirm" | "scan";

export function resolveTotpSetupStep(
  enrollment: GuardApprovalGateTotpEnrollment | null,
): TotpSetupStep {
  return enrollment !== null ? "scan" : "confirm";
}

export function hasApprovalGateSettingsChanged(
  gateConfig: GuardApprovalGatePublicConfig | null,
  enabled: boolean,
  cooldownSeconds: number,
  strictAllDecisions: boolean,
): boolean {
  if (gateConfig === null) {
    return false;
  }
  return (
    enabled !== gateConfig.enabled
    || cooldownSeconds !== gateConfig.cooldown_seconds
    || strictAllDecisions !== gateConfig.strict_all_decisions
  );
}

export function effectiveApprovalGateCooldownSeconds(
  cooldownSeconds: number,
  totpEnabled: boolean,
): number {
  return totpEnabled ? 0 : cooldownSeconds;
}

export function resolveTotpSetupModalTitle(isConfirmStep: boolean): string {
  if (isConfirmStep) {
    return "Confirm your approval password";
  }
  return "Scan and verify";
}

export function resolveTotpSetupModalDescription(isConfirmStep: boolean): string {
  if (isConfirmStep) {
    return "Guard needs your approval password before it can generate a QR code for your authenticator app.";
  }
  return "Open your authenticator app, add an account, scan the code, then enter the live six-digit code.";
}

type SettingsState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; payload: GuardSettingsPayload };

const actionOptions = [
  { value: "allow", label: "Allow" },
  { value: "warn", label: "Allow and record" },
  { value: "review", label: "Ask once" },
  { value: "require-reapproval", label: "Ask every time" },
  { value: "sandbox-required", label: "Run in sandbox" },
  { value: "block", label: "Stop" },
];

const surfacePolicyOptions = [
  { value: "attention-aware", label: "In the app when possible" },
  { value: "approval-center", label: "Always in Guard" },
  { value: "native-only", label: "Never open a browser" },
];

const attentionSeverityOptions = [
  { value: "critical", label: "Critical risk" },
  { value: "high", label: "High or critical risk" },
  { value: "medium", label: "Medium risk or higher" },
  { value: "low", label: "Any identified risk" },
];

const riskControls = [
  { key: "local_secret_read", label: "Local secrets", description: "Files such as .env, .npmrc, .netrc, SSH keys, and cloud credentials.", consequence: RISK_CONTROL_CONSEQUENCES["local_secret_read"] },
  { key: "credential_exfiltration", label: "Credential sharing", description: "Commands or scripts that appear to send keys, tokens, or credentials away.", consequence: RISK_CONTROL_CONSEQUENCES["credential_exfiltration"] },
  { key: "data_flow_exfiltration", label: "Secret data flow", description: "Detected source-to-sink route where a local secret is read and its value reaches a network or external sink.", consequence: RISK_CONTROL_CONSEQUENCES["data_flow_exfiltration"] },
  { key: "destructive_shell", label: "Destructive commands", description: "Shell actions that delete, overwrite, or rewrite local files.", consequence: RISK_CONTROL_CONSEQUENCES["destructive_shell"] },
  { key: "encoded_execution", label: "Hidden scripts", description: "Encoded, encrypted, or decoded-and-run command payloads.", consequence: RISK_CONTROL_CONSEQUENCES["encoded_execution"] },
  { key: "network_egress", label: "New network destinations", description: "Outbound connections Guard has not seen in this context.", consequence: RISK_CONTROL_CONSEQUENCES["network_egress"] },
  { key: "prompt_injection", label: "Prompt injection", description: "Prompts that try to override Guard, leak secrets, or weaken review.", consequence: RISK_CONTROL_CONSEQUENCES["prompt_injection"] },
  { key: "mcp_dangerous_tool", label: "Connected tools", description: "Tool calls that can read files, run commands, or reach the network.", consequence: RISK_CONTROL_CONSEQUENCES["mcp_dangerous_tool"] },
  { key: "malicious_skill", label: "Skills", description: "Agent skills from unknown or risky sources.", consequence: RISK_CONTROL_CONSEQUENCES["malicious_skill"] },
  { key: "package_script", label: "Package scripts", description: "Lifecycle scripts such as postinstall, prepare, and prepublish.", consequence: RISK_CONTROL_CONSEQUENCES["package_script"] },
  { key: "persistence", label: "Persistence", description: "Startup files, launch agents, scheduled jobs, and recurring hooks.", consequence: RISK_CONTROL_CONSEQUENCES["persistence"] },
  { key: "guard_bypass", label: "Guard bypass", description: "Attempts to disable Guard hooks, policies, or approval flow.", consequence: RISK_CONTROL_CONSEQUENCES["guard_bypass"] },
  { key: "cloud_advisory", label: "Cloud advisories", description: "Team and Cloud guidance for known risky patterns.", consequence: RISK_CONTROL_CONSEQUENCES["cloud_advisory"] },
  { key: "encoded_exfiltration", label: "Encoded exfiltration", description: "Encoded payloads that hide secret extraction and network transfer.", consequence: RISK_CONTROL_CONSEQUENCES["encoded_exfiltration"] },
  { key: "package_unknown", label: "Unrecognized packages", description: "Packages Guard cannot identify or find reputation for.", consequence: RISK_CONTROL_CONSEQUENCES["package_unknown"] },
  { key: "package_lockfile_drift", label: "Lockfile bumps", description: "Manifest dependencies the lockfile does not pin yet.", consequence: RISK_CONTROL_CONSEQUENCES["package_lockfile_drift"] },
  { key: "package_direct_source", label: "Direct package sources", description: "Git, URL, archive, local-path and replaced sources instead of the registry.", consequence: RISK_CONTROL_CONSEQUENCES["package_direct_source"] },
  { key: "package_custom_registry", label: "Custom registries", description: "Installs that use a non-default package index or registry.", consequence: RISK_CONTROL_CONSEQUENCES["package_custom_registry"] },
  { key: "package_install", label: "Every package install", description: "Every package install or update, even with no risk signal.", consequence: RISK_CONTROL_CONSEQUENCES["package_install"] },
  { key: "low_trust_artifact", label: "Low trust scores", description: "Skills, MCP servers, and plugins scoring below 80 in the HOL Registry.", consequence: RISK_CONTROL_CONSEQUENCES["low_trust_artifact"] },
  { key: "runtime_known_vulnerable", label: "Vulnerable runtimes", description: "Node.js builds with a known high or critical advisory, checked before launch.", consequence: RISK_CONTROL_CONSEQUENCES["runtime_known_vulnerable"] },
] as const;

type RiskKey = (typeof riskControls)[number]["key"];

const riskProfileActions: Record<"relaxed" | "balanced" | "strict" | "custom", Record<RiskKey, string>> = {
  relaxed: {
    local_secret_read: "warn",
    credential_exfiltration: "warn",
    data_flow_exfiltration: "warn",
    destructive_shell: "warn",
    encoded_execution: "warn",
    network_egress: "allow",
    prompt_injection: "warn",
    mcp_dangerous_tool: "warn",
    malicious_skill: "warn",
    package_script: "warn",
    persistence: "warn",
    guard_bypass: "warn",
    cloud_advisory: "allow",
    encoded_exfiltration: "warn",
    package_unknown: "allow",
    package_lockfile_drift: "allow",
    package_direct_source: "allow",
    package_custom_registry: "allow",
    package_install: "allow",
    low_trust_artifact: "warn",
    runtime_known_vulnerable: "warn"
  },
  balanced: {
    local_secret_read: "require-reapproval",
    credential_exfiltration: "require-reapproval",
    data_flow_exfiltration: "require-reapproval",
    destructive_shell: "require-reapproval",
    encoded_execution: "require-reapproval",
    network_egress: "warn",
    prompt_injection: "require-reapproval",
    mcp_dangerous_tool: "require-reapproval",
    malicious_skill: "require-reapproval",
    package_script: "warn",
    persistence: "require-reapproval",
    guard_bypass: "block",
    cloud_advisory: "warn",
    encoded_exfiltration: "require-reapproval",
    package_unknown: "allow",
    package_lockfile_drift: "allow",
    package_direct_source: "allow",
    package_custom_registry: "allow",
    package_install: "allow",
    low_trust_artifact: "require-reapproval",
    runtime_known_vulnerable: "require-reapproval"
  },
  strict: {
    local_secret_read: "require-reapproval",
    credential_exfiltration: "require-reapproval",
    data_flow_exfiltration: "block",
    destructive_shell: "require-reapproval",
    encoded_execution: "require-reapproval",
    network_egress: "require-reapproval",
    prompt_injection: "block",
    mcp_dangerous_tool: "block",
    malicious_skill: "block",
    package_script: "require-reapproval",
    persistence: "block",
    guard_bypass: "block",
    cloud_advisory: "require-reapproval",
    encoded_exfiltration: "block",
    package_unknown: "block",
    package_lockfile_drift: "require-reapproval",
    package_direct_source: "require-reapproval",
    package_custom_registry: "allow",
    package_install: "allow",
    low_trust_artifact: "require-reapproval",
    runtime_known_vulnerable: "block"
  },
  custom: {
    local_secret_read: "require-reapproval",
    credential_exfiltration: "require-reapproval",
    data_flow_exfiltration: "require-reapproval",
    destructive_shell: "require-reapproval",
    encoded_execution: "require-reapproval",
    network_egress: "warn",
    prompt_injection: "require-reapproval",
    mcp_dangerous_tool: "require-reapproval",
    malicious_skill: "require-reapproval",
    package_script: "warn",
    persistence: "require-reapproval",
    guard_bypass: "block",
    cloud_advisory: "warn",
    encoded_exfiltration: "require-reapproval",
    package_unknown: "allow",
    package_lockfile_drift: "allow",
    package_direct_source: "allow",
    package_custom_registry: "allow",
    package_install: "allow",
    low_trust_artifact: "require-reapproval",
    runtime_known_vulnerable: "require-reapproval"
  }
};

function normalizeSettingsPayload(payload: GuardSettingsPayload): GuardSettingsPayload {
  return { ...payload, settings: normalizeGuardSettings(payload.settings) };
}

function normalizeGuardSettings(settings: GuardSettings): GuardSettings {
  const securityLevel = settings.security_level === "gentle" ? "relaxed" : settings.security_level;
  const defaults = riskProfileActions[securityLevel];
  const explicitOverrides = settings.risk_action_overrides ?? {};
  const effectiveRiskActions = riskControls.reduce<Record<RiskKey, string>>((actions, risk) => {
    actions[risk.key] = settings.risk_actions?.[risk.key] ?? explicitOverrides[risk.key] ?? defaults[risk.key];
    return actions;
  }, {} as Record<RiskKey, string>);
  const posture = isProtectionPosture(settings.protection_posture)
    ? settings.protection_posture
    : deriveProtectionPosture(settings.mode, securityLevel);
  return {
    ...normalizePresentationSettings(settings),
    protection_posture: posture,
    watch_auto_revert_hours: settings.watch_auto_revert_hours ?? 24,
    security_level: securityLevel,
    risk_actions: effectiveRiskActions,
    risk_action_overrides: explicitOverrides,
    harness_risk_actions: settings.harness_risk_actions ?? {},
    harness_postures: normalizeHarnessPostures(settings.harness_postures)
  };
}

function applyProtectionPosture(settings: GuardSettings, posture: ProtectionPosture): GuardSettings {
  if (posture === "watch") {
    return {
      ...settings,
      protection_posture: "watch",
      protection_posture_explicit: true,
      mode: "observe",
    };
  }
  const securityLevel = posture === "extra_careful" ? "strict" : "balanced";
  return {
    ...settings,
    protection_posture: posture,
    protection_posture_explicit: true,
    mode: "enforce",
    security_level: securityLevel,
    risk_actions: riskProfileActions[securityLevel],
    risk_action_overrides: {},
  };
}

function currentProtectionPosture(settings: GuardSettings): ProtectionPosture {
  if (isProtectionPosture(settings.protection_posture)) {
    return settings.protection_posture;
  }
  return deriveProtectionPosture(settings.mode, settings.security_level);
}

function lockedSetting(settings: GuardSettings, key: string): boolean {
  return settings.managed_locked_settings?.includes(key) === true;
}

function lockedProtectionPostures(settings: GuardSettings): ProtectionPosture[] {
  const allPostures: ProtectionPosture[] = ["protected", "extra_careful", "watch"];
  if (lockedSetting(settings, "protection_posture")) {
    const current = currentProtectionPosture(settings);
    return allPostures.filter((posture) => posture !== current);
  }
  if (lockedSetting(settings, "mode") && settings.mode !== "observe") {
    return ["watch"];
  }
  return [];
}

function buildConsequenceSummary(settings: GuardSettings): string {
  const posture = currentProtectionPosture(settings);
  if (posture === "watch") {
    return "Protection is off. Guard is only recording.";
  }
  if (posture === "extra_careful") {
    return "Guard will also ask the first time this project talks to a new site or installs a new tool.";
  }
  if (settings.security_level === "custom") {
    const postureLabel = PROTECTION_POSTURE_COPY[posture].label;
    return `Using custom rules on top of ${postureLabel}.`;
  }
  return "Guard stops dangerous actions automatically. Choose how blocked requests are handled in Approval gate.";
}

export function hasUnsavedChanges(saved: GuardSettings | null, draft: GuardSettings | null): boolean {
  if (saved === null || draft === null) return false;
  return JSON.stringify(saved) !== JSON.stringify(draft);
}

export function applyApprovalGateDraft(
  settings: GuardSettings,
  updates: {
    enabled: boolean;
    cooldown_seconds: number;
    strict_all_decisions?: boolean;
  }
): GuardSettings {
  const gate = settings.approval_gate;
  if (gate !== undefined) {
    return {
      ...settings,
      approval_gate: {
        ...gate,
        enabled: updates.enabled,
        cooldown_seconds: updates.cooldown_seconds,
        strict_all_decisions: updates.strict_all_decisions ?? gate.strict_all_decisions,
      },
    };
  }
  return {
    ...settings,
    approval_gate: {
      enabled: updates.enabled,
      configured: false,
      cooldown_seconds: updates.cooldown_seconds,
      cooldown_active: false,
      cooldown_expires_at: null,
      locked_until: null,
      fail_closed: false,
      strict_all_decisions: updates.strict_all_decisions ?? false,
      totp_enabled: false,
      totp_pending: false,
    },
  };
}

function saveStatusText(saveSuccess: boolean, saveError: string | null): string {
  if (saveSuccess) {
    return "Settings saved successfully.";
  }
  return saveError ?? "";
}

type SettingsWorkspaceProps = {
  onApprovalGateChange?: (gate: GuardApprovalGatePublicConfig) => void;
  performSettingsWrite?: (write: () => Promise<GuardSettingsPayload>) => Promise<GuardSettingsPayload>;
  contextOnly?: boolean;
  onNavigate?: (pathname: string) => void;
};

const writeSettingsDirectly = (write: () => Promise<GuardSettingsPayload>) => write();

export function SettingsWorkspace({ onApprovalGateChange, performSettingsWrite = writeSettingsDirectly, contextOnly = false, onNavigate }: SettingsWorkspaceProps) {
  const [returnTo] = useState(() => new URLSearchParams(window.location.search).get("returnTo"));
  const returnToExtensions = returnTo === "extensions";
  const joiningCluster = returnTo === "cluster-join";
  const clusterPath = joiningCluster ? "/clusters/join" : "/clusters";
  const approvalSetupRef = useRef<HTMLDivElement>(null);
  const [state, setState] = useState<SettingsState>({ kind: "loading" });
  const [draft, setDraft] = useState<GuardSettings | null>(null);
  const [saving, setSaving] = useState(false);
  const [contextAssistanceBusy, setContextAssistanceBusy] = useState(false);
  // The Watch banner saves on its own; hold the page Save while it runs so an
  // older draft cannot land after it and turn Watch back on.
  const [watchBannerBusy, setWatchBannerBusy] = useState(false);
  const [saveSuccess, setSaveSuccess] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [clearingApprovals, setClearingApprovals] = useState(false);
  const [clearingEvidence, setClearingEvidence] = useState(false);
  const [clearingReviewQueue, setClearingReviewQueue] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [repairing, setRepairing] = useState(false);
  const [settingUpNotifications, setSettingUpNotifications] = useState(false);
  const [notificationSetup, setNotificationSetup] = useState<GuardNotificationSetupResult | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [actionMessageKind, setActionMessageKind] = useState<"success" | "error">("success");
  const [perfSnapshot, setPerfSnapshot] = useState<GuardRuntimeSnapshot | null>(null);
  const [pendingMode, setPendingMode] = useState<GuardSettings["mode"] | null>(null);
  const [pendingPosture, setPendingPosture] = useState<ProtectionPosture | null>(null);
  const [activeTab, setActiveTab] = useState<LocalSettingsTabKey>(() => resolveInitialSettingsTab(window.location.search));
  const [pulseSetupOpen, setPulseSetupOpen] = useState(false);
  // A committed disable must remain blocked even when the Approval tab unmounts.
  const [pulseRefreshRequired, setPulseRefreshRequired] = useState(false);
  const requirePulseRefresh = useCallback(() => setPulseRefreshRequired(true), []);
  const [searchQuery, setSearchQuery] = useState("");
  useEffect(() => {
    if (!returnToExtensions || activeTab !== "approval" || state.kind !== "ready") return;
    approvalSetupRef.current?.focus();
    approvalSetupRef.current?.scrollIntoView({ block: "start" });
  }, [returnToExtensions, activeTab, state.kind]);
  const [importingSettings, setImportingSettings] = useState(false);
  const [resettingSettings, setResettingSettings] = useState(false);
  const [exportingSettings, setExportingSettings] = useState(false);
  const settingsImportInputRef = useRef<HTMLInputElement>(null);
  const saveSuccessTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const savedSettingsRef = useRef<GuardSettings | null>(null);
  const setupGateRevertRef = useRef<{ enabled: boolean; gate: GuardSettings["approval_gate"] } | null>(null);
  const [approvalGateEnabled, setApprovalGateEnabled] = useState(false);
  const [approvalGateTotpCode, setApprovalGateTotpCode] = useState("");
  const [approvalGateTotpDeviceLabel, setApprovalGateTotpDeviceLabel] = useState("local-device");
  const [approvalGateStrictAllDecisions, setApprovalGateStrictAllDecisions] = useState(false);
  const [approvalGateCooldown, setApprovalGateCooldown] = useState(0);
  const { confirm: requestConfirmation, dialog: confirmDialog } = useConfirmDialog();
  const [totpEnrollment, setTotpEnrollment] = useState<GuardApprovalGateTotpEnrollment | null>(null);
  const [totpSetupOpen, setTotpSetupOpen] = useState(false);
  const [totpSetupStep, setTotpSetupStep] = useState<TotpSetupStep>("confirm");
  const [totpActionPassword, setTotpActionPassword] = useState("");
  const [totpActionPending, setTotpActionPending] = useState<"enroll" | "verify" | "disable" | null>(null);
  const [totpActionError, setTotpActionError] = useState<string | null>(null);
  const [proofModalOpen, setProofModalOpen] = useState(false);
  const [proofModalMode, setProofModalMode] = useState<SettingsSaveProofMode>("verify-save");
  const [proofModalError, setProofModalError] = useState<string | null>(null);
  const [proofModalPending, setProofModalPending] = useState(false);
  const [pendingProofAction, setPendingProofAction] = useState<
    | { kind: "save"; scope?: SettingsSaveScope }
    | {
        kind: "maintenance";
        action:
          | "clear-approvals"
          | "clear-queue"
          | "revoke-cooldown"
          | "disable-totp"
          | "import-settings"
          | "reset-settings";
        importExport?: GuardSettingsExport;
      }
    | null
  >(null);

  useEffect(() => {
    let cancelled = false;
    fetchSettings()
      .then((payload) => {
        if (!cancelled) {
          const normalizedPayload = normalizeSettingsPayload(payload);
          setState({ kind: "ready", payload: normalizedPayload });
          setDraft(normalizedPayload.settings);
          savedSettingsRef.current = normalizedPayload.settings;
          const gate = normalizedPayload.settings.approval_gate;
          if (gate !== undefined) {
            setApprovalGateEnabled(gate.enabled);
            setApprovalGateCooldown(gate.cooldown_seconds);
            setApprovalGateStrictAllDecisions(gate.strict_all_decisions);
            onApprovalGateChange?.(gate);
            setPulseRefreshRequired(false);
          }
        }
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setState({ kind: "error", message: error instanceof Error ? error.message : "Unable to load Guard settings." });
        }
      });
    return () => { cancelled = true; };
  }, [onApprovalGateChange]);

  useEffect(() => {
    let cancelled = false;
    fetchRuntimeSnapshot()
      .then((snapshot) => { if (!cancelled) setPerfSnapshot(snapshot); })
      .catch((_err: unknown) => {});
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    return () => { if (saveSuccessTimerRef.current !== null) clearTimeout(saveSuccessTimerRef.current); };
  }, []);

  useEffect(() => {
    const handlePopState = () => {
      if (pulseSetupOpen) return;
      setActiveTab(resolveInitialSettingsTab(window.location.search));
      setActionMessage(null);
    };
    window.addEventListener("popstate", handlePopState);
    return () => window.removeEventListener("popstate", handlePopState);
  }, [pulseSetupOpen]);

  useEffect(() => {
    function handleBeforeUnload(event: BeforeUnloadEvent) {
      if (hasUnsavedChanges(savedSettingsRef.current, draft)) {
        event.preventDefault();
        event.returnValue = "";
      }
    }
    window.addEventListener("beforeunload", handleBeforeUnload);
    return () => window.removeEventListener("beforeunload", handleBeforeUnload);
  }, [draft]);

  const handleTabChange = useCallback((tab: LocalSettingsTabKey) => {
    setActiveTab(tab);
    setActionMessage(null);
    const url = new URL(window.location.href);
    url.searchParams.set("section", tab);
    window.history.replaceState({}, "", `${url.pathname}${url.search}${url.hash}`);
  }, []);

  const handleSearchChange = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    setSearchQuery(event.target.value);
  }, []);

  const handleStringChange = useCallback(
    (key: keyof GuardSettings) => (event: ChangeEvent<HTMLSelectElement | HTMLInputElement>) => {
      setDraft((value) => value === null ? value : { ...value, [key]: event.target.value });
      setSaveError(null);
    },
    []
  );

  const handlePresentationModeChange = useCallback((event: ChangeEvent<HTMLSelectElement>) => {
    const nextMode = parsePresentationMode(event.target.value);
    if (nextMode === null) return;
    setDraft((value) => value === null ? value : applyPresentationMode(value, nextMode));
    setSaveError(null);
  }, []);

  const handleSecurityLevelChange = useCallback((securityLevel: GuardSettings["security_level"]) => {
    setDraft((value) => {
      if (value === null) return value;
      if (securityLevel === "custom") return { ...value, security_level: securityLevel };
      const normalizedLevel = securityLevel === "gentle" ? "relaxed" : securityLevel;
      return {
        ...value,
        security_level: normalizedLevel,
        risk_actions: riskProfileActions[normalizedLevel],
        risk_action_overrides: {},
        harness_risk_actions: {},
      };
    });
    setSaveError(null);
  }, []);

  const handleSwitchToCustomFineTuning = useCallback(() => {
    handleSecurityLevelChange("custom");
  }, [handleSecurityLevelChange]);

  const handleRiskActionChange = useCallback(
    (riskKey: string) => (event: ChangeEvent<HTMLSelectElement>) => {
      setDraft((value) => {
        if (value === null) return value;
        return { ...value, security_level: "custom", risk_actions: { ...value.risk_actions, [riskKey]: event.target.value }, risk_action_overrides: { ...value.risk_action_overrides, [riskKey]: event.target.value } };
      });
      setSaveError(null);
    },
    []
  );

  const handleCodexSecretReadChange = useCallback((event: ChangeEvent<HTMLSelectElement>) => {
    setDraft((value) => {
      if (value === null) return value;
      return { ...value, security_level: "custom", harness_risk_actions: { ...value.harness_risk_actions, codex: { ...(value.harness_risk_actions.codex ?? {}), local_secret_read: event.target.value } } };
    });
    setSaveError(null);
  }, []);

  const handleTimeoutChange = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    const nextValue = Number.parseInt(event.target.value, 10);
    const nextTimeout = Number.isNaN(nextValue) ? 0 : nextValue;
    setDraft((value) => value === null ? value : { ...value, approval_wait_timeout_seconds: nextTimeout });
    setSaveError(null);
  }, []);

  const handleNumberChange = useCallback(
    (key: keyof GuardSettings) => (event: ChangeEvent<HTMLInputElement>) => {
      const value = wholeNumber(event.target.value);
      setDraft((settings) => settings === null ? settings : { ...settings, [key]: value });
      setSaveError(null);
    },
    [],
  );

  const handleModeChange = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    const nextMode = event.target.value as GuardSettings["mode"];
    if (nextMode === "observe") { setPendingMode(nextMode); return; }
    setDraft((value) => value === null ? value : { ...value, mode: nextMode });
    setSaveError(null);
  }, []);

  const applyDraftPosture = useCallback((posture: ProtectionPosture) => {
    setDraft((value) => value === null ? value : applyProtectionPosture(value, posture));
    setSaveError(null);
  }, []);

  const setDraftSettings = useCallback((settings: GuardSettings) => {
    setDraft(settings);
    setSaveError(null);
  }, []);

  const handleProtectionPostureChange = useCallback((posture: ProtectionPosture) => {
    if (posture === "watch") {
      setPendingPosture(posture);
      return;
    }
    applyDraftPosture(posture);
  }, [applyDraftPosture]);

  // The banner has already saved the change (with approval proof when the gate
  // is on). Record the saved settings and end Watch in the draft too, keeping
  // any other unsaved edits on the page.
  const handleProtectionTurnedOn = useCallback((payload: GuardSettingsPayload | null) => {
    if (payload !== null) {
      const normalizedPayload = normalizeSettingsPayload(payload);
      setState({ kind: "ready", payload: normalizedPayload });
      savedSettingsRef.current = normalizedPayload.settings;
    }
    setDraft((value) => {
      if (value === null) return value;
      const cleared = clearHarnessWatchOverrides(value);
      return currentProtectionPosture(cleared) === "watch" ? applyProtectionPosture(cleared, "protected") : cleared;
    });
    setSaveError(null);
  }, []);

  const handleWatchAutoRevertToggle = useCallback((checked: boolean) => {
    setDraft((value) => value === null ? value : { ...value, watch_auto_revert_hours: checked ? 24 : 0 });
    setSaveError(null);
  }, []);

  const confirmModeChange = useCallback(() => {
    if (pendingPosture === "watch") {
      applyDraftPosture("watch");
      setPendingPosture(null);
      setPendingMode(null);
      return;
    }
    if (pendingMode === null) return;
    setDraft((value) => value === null ? value : { ...value, mode: pendingMode });
    setPendingMode(null);
    setSaveError(null);
  }, [applyDraftPosture, pendingMode, pendingPosture]);

  const cancelModeChange = useCallback(() => {
    setPendingMode(null);
    setPendingPosture(null);
  }, []);

  const handleBooleanChange = useCallback(
    (key: keyof GuardSettings) => (event: ChangeEvent<HTMLInputElement>) => {
      setDraft((value) => value === null ? value : { ...value, [key]: event.target.checked });
      setSaveError(null);
    },
    []
  );

  const handleTelemetryToggle = useCallback((checked: boolean) => {
    setDraft((value) => value === null ? value : { ...value, telemetry: checked });
    setSaveError(null);
  }, []);

  const handleSyncToggle = useCallback((checked: boolean) => {
    setDraft((value) => value === null ? value : { ...value, sync: checked });
    setSaveError(null);
  }, []);

  const handleBillingToggle = useCallback((checked: boolean) => {
    setDraft((value) => value === null ? value : { ...value, billing: checked });
    setSaveError(null);
  }, []);

  const handleApprovalGateToggle = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    const checked = event.target.checked;
    setApprovalGateEnabled(checked);
    setDraft((value) =>
      value === null
        ? value
        : applyApprovalGateDraft(value, {
          enabled: checked,
          cooldown_seconds: approvalGateCooldown,
          strict_all_decisions: approvalGateStrictAllDecisions,
        })
    );
    setSaveError(null);
  }, [approvalGateCooldown, approvalGateStrictAllDecisions]);

  const handleApprovalGateTotpCode = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    setApprovalGateTotpCode(event.target.value);
    setTotpActionError(null);
  }, []);
  const handleApprovalGateTotpDeviceLabel = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    setApprovalGateTotpDeviceLabel(event.target.value);
    setTotpActionError(null);
  }, []);
  const handleTotpActionPasswordChange = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    setTotpActionPassword(event.target.value);
    setTotpActionError(null);
  }, []);
  const handleOpenTotpSetup = useCallback(() => {
    setTotpSetupStep(resolveTotpSetupStep(totpEnrollment));
    setTotpActionError(null);
    setTotpSetupOpen(true);
  }, [totpEnrollment]);
  const handleCloseTotpSetup = useCallback(() => {
    setTotpSetupOpen(false);
    setTotpSetupStep("confirm");
    if (totpEnrollment === null) {
      setTotpActionPassword("");
    }
    setTotpActionError(null);
  }, [totpEnrollment]);

  const handleApprovalGateCooldownChange = useCallback((event: ChangeEvent<HTMLSelectElement>) => {
    const next = Number(event.target.value);
    setApprovalGateCooldown(next);
    setDraft((value) =>
      value === null
        ? value
        : applyApprovalGateDraft(value, {
          enabled: approvalGateEnabled,
          cooldown_seconds: next,
          strict_all_decisions: approvalGateStrictAllDecisions,
        })
    );
    setSaveError(null);
  }, [approvalGateEnabled, approvalGateStrictAllDecisions]);
  const handleApprovalGateStrictAllDecisions = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    const strict = event.target.checked;
    setApprovalGateStrictAllDecisions(strict);
    setDraft((value) =>
      value === null
        ? value
        : applyApprovalGateDraft(value, {
          enabled: approvalGateEnabled,
          cooldown_seconds: approvalGateCooldown,
          strict_all_decisions: strict,
        })
    );
    setSaveError(null);
  }, [approvalGateEnabled, approvalGateCooldown]);

  const applyLoadedSettingsPayload = useCallback((normalizedPayload: GuardSettingsPayload) => {
    setState({ kind: "ready", payload: normalizedPayload });
    setDraft(normalizedPayload.settings);
    savedSettingsRef.current = normalizedPayload.settings;
    const gate = normalizedPayload.settings.approval_gate;
    if (gate !== undefined) {
      setApprovalGateEnabled(gate.enabled);
      setApprovalGateCooldown(gate.cooldown_seconds);
      setApprovalGateStrictAllDecisions(gate.strict_all_decisions);
      onApprovalGateChange?.(gate);
    }
  }, [onApprovalGateChange]);

  const handleContextAssistanceChange = useCallback((config: GuardContextAssistanceConfig) => {
    setDraft((current) => current ? { ...current, context_assistance: config } : current);
    setSaveSuccess(false);
  }, []);

  const handleCigarSelectionChanged = useCallback((config: GuardContextAssistanceConfig, previous: GuardContextAssistanceConfig) => {
    const saved = savedSettingsRef.current;
    if (!saved) return;
    const next = withCigarSelection(saved, config, previous);
    if (next === saved) return;
    savedSettingsRef.current = next;
    setDraft((current) => current ? withCigarSelection(current, config, previous, true) : current);
    setState((current) => current.kind === "ready" ? {
      ...current, payload: { ...current.payload, settings: withCigarSelection(current.payload.settings, config, previous) },
    } : current);
  }, []);

  const handleContextAssistanceStopped = useCallback((config: GuardContextAssistanceConfig) => {
    const saved = savedSettingsRef.current;
    if (saved) savedSettingsRef.current = settingsWithContextOff(saved, config);
    setDraft((current) => current ? settingsWithContextOff(current, config) : current);
    setState((current) => current.kind === "ready" ? {
      ...current, payload: { ...current.payload, settings: settingsWithContextOff(current.payload.settings, config) },
    } : current);
  }, []);

  const openProofModal = useCallback((
    mode: SettingsSaveProofMode,
    action: NonNullable<typeof pendingProofAction>,
  ) => {
    setProofModalMode(mode);
    setPendingProofAction(action);
    setProofModalError(null);
    setProofModalOpen(true);
  }, []);

  const closeProofModal = useCallback(() => {
    if (proofModalPending) {
      return;
    }
    const revertGate = setupGateRevertRef.current;
    if (proofModalMode === "setup-gate" && revertGate !== null) {
      setApprovalGateEnabled(revertGate.enabled);
      setDraft((value) => value === null ? value : { ...value, approval_gate: revertGate.gate });
    }
    setupGateRevertRef.current = null;
    setProofModalOpen(false);
    setPendingProofAction(null);
    setProofModalError(null);
  }, [proofModalPending, proofModalMode, approvalGateCooldown, approvalGateStrictAllDecisions]);

  const executeSave = useCallback(async (proof?: SettingsSaveProofCredentials, scope: SettingsSaveScope = "all") => {
    if (draft === null) {
      return;
    }
    const fromModal = proof !== undefined;
    if (!fromModal) {
      setSaving(true);
      setSaveError(null);
      setSaveSuccess(false);
    }
    try {
      const approvalGateUpdate: GuardApprovalGatePublicConfig & {
        current_password?: string;
        new_password?: string;
        confirm_password?: string;
        totp_code?: string;
      } = {
        enabled: approvalGateEnabled,
        configured: draft.approval_gate?.configured ?? false,
        cooldown_seconds: approvalGateCooldown,
        cooldown_active: draft.approval_gate?.cooldown_active ?? false,
        cooldown_expires_at: draft.approval_gate?.cooldown_expires_at ?? null,
        locked_until: draft.approval_gate?.locked_until ?? null,
        fail_closed: draft.approval_gate?.fail_closed ?? false,
        strict_all_decisions: approvalGateStrictAllDecisions,
        totp_enabled: draft.approval_gate?.totp_enabled ?? false,
        totp_pending: draft.approval_gate?.totp_pending ?? false,
        ...(proof?.currentPassword ? { current_password: proof.currentPassword } : {}),
        ...(proof?.newPassword ? { new_password: proof.newPassword } : {}),
        ...(proof?.confirmPassword ? { confirm_password: proof.confirmPassword } : {}),
        ...(proof?.totpCode ? { totp_code: proof.totpCode } : {}),
      };
      let settingsToSave: GuardSettingsUpdate;
      if (scope === "approval-gate") {
        settingsToSave = { approval_gate: approvalGateUpdate };
      } else {
        // A presentation-only save is a free preference change: the daemon
        // accepts it without the high-risk gate, so it must carry only the
        // presentation keys (no approval_gate, no risk_actions).
        const presentationOnlyPayload = presentationOnlySavePayload(draft, savedSettingsRef.current);
        if (presentationOnlyPayload !== null) {
          settingsToSave = presentationOnlyPayload;
        } else {
          settingsToSave = {
            ...withHarnessPosturePatch(
              buildSettingsUpdatePayload(draft, savedSettingsRef.current),
              draft,
              savedSettingsRef.current,
            ),
            risk_actions: draft.security_level === "custom" ? draft.risk_actions : draft.risk_action_overrides,
            approval_gate: approvalGateUpdate,
          };
        }
      }
      const payload = await performSettingsWrite(() => updateSettings(settingsToSave));
      applyLoadedSettingsPayload(normalizeSettingsPayload(payload));
      if (!fromModal) {
        setSaveSuccess(true);
        if (saveSuccessTimerRef.current !== null) clearTimeout(saveSuccessTimerRef.current);
        saveSuccessTimerRef.current = setTimeout(() => setSaveSuccess(false), 2000);
      } else {
        setSaveSuccess(true);
        setSaveError(null);
        if (saveSuccessTimerRef.current !== null) clearTimeout(saveSuccessTimerRef.current);
        saveSuccessTimerRef.current = setTimeout(() => setSaveSuccess(false), 2000);
      }
    } catch (error) {
      if (fromModal) {
        throw error;
      }
      setSaveError(error instanceof Error ? error.message : "Unable to save settings.");
    } finally {
      if (!fromModal) {
        setSaving(false);
      }
    }
  }, [
    draft,
    approvalGateEnabled,
    approvalGateCooldown,
    approvalGateStrictAllDecisions,
    applyLoadedSettingsPayload,
    performSettingsWrite,
  ]);

  const executeMaintenanceWithProof = useCallback(async (
    action: "clear-approvals" | "clear-queue" | "revoke-cooldown" | "disable-totp",
    proof: SettingsSaveProofCredentials,
  ) => {
    const password = proof.currentPassword?.trim() ?? "";
    const totpCode = proof.totpCode?.trim() ?? "";
    if (action === "clear-approvals") {
      setClearingApprovals(true);
      setActionMessage(null);
      try {
        await clearPolicy({
          all: true,
          approval_password: password || undefined,
          approval_totp_code: totpCode || undefined,
        });
        setActionMessage("Saved approvals cleared. Guard will ask again for future matching actions.");
        setActionMessageKind("success");
      } finally {
        setClearingApprovals(false);
      }
      return;
    }
    if (action === "clear-queue") {
      setClearingReviewQueue(true);
      setActionMessage(null);
      try {
        const result = await clearReviewQueue(buildClearReviewQueuePayload({
          approvalPassword: password,
          approvalTotpCode: totpCode,
        }));
        setActionMessage(`Review queue cleared. Removed ${result.cleared} pending ${result.cleared === 1 ? "item" : "items"}.`);
        setActionMessageKind("success");
      } finally {
        setClearingReviewQueue(false);
      }
      return;
    }
    if (action === "revoke-cooldown") {
      try {
        const payload = await revokeApprovalGateCooldown(
          password,
          totpCode.length > 0 ? totpCode : undefined,
        );
        const normalizedPayload = normalizeSettingsPayload(payload);
        const gate = normalizedPayload.settings.approval_gate;
        setState({ kind: "ready", payload: normalizedPayload });
        setDraft(normalizedPayload.settings);
        savedSettingsRef.current = normalizedPayload.settings;
        if (gate !== undefined) {
          setApprovalGateEnabled(gate.enabled);
          setApprovalGateCooldown(gate.cooldown_seconds);
          setApprovalGateStrictAllDecisions(gate.strict_all_decisions);
          onApprovalGateChange?.(gate);
        }
        setActionMessage("Cooldown revoked successfully.");
        setActionMessageKind("success");
      } catch (error) {
        throw error;
      }
      return;
    }
    setTotpActionPending("disable");
    setTotpActionError(null);
    try {
      const payload = await disableApprovalGateTotp(password, totpCode);
      const normalizedPayload = normalizeSettingsPayload(payload);
      const gate = normalizedPayload.settings.approval_gate;
      setState({ kind: "ready", payload: normalizedPayload });
      setDraft(normalizedPayload.settings);
      savedSettingsRef.current = normalizedPayload.settings;
      if (gate !== undefined) {
        setApprovalGateEnabled(gate.enabled);
        setApprovalGateCooldown(gate.cooldown_seconds);
        setApprovalGateStrictAllDecisions(gate.strict_all_decisions);
        onApprovalGateChange?.(gate);
      }
      setApprovalGateTotpCode("");
      setTotpActionPassword("");
      setTotpEnrollment(null);
      setTotpSetupOpen(false);
      setTotpSetupStep("confirm");
      setActionMessage("Authenticator app disconnected.");
      setActionMessageKind("success");
    } finally {
      setTotpActionPending(null);
    }
  }, [onApprovalGateChange]);

  const executeImportSettings = useCallback(async (
    settingsExport: GuardSettingsExport,
    proof?: SettingsSaveProofCredentials,
  ) => {
    setImportingSettings(true);
    setActionMessage(null);
    try {
      const payload = await performSettingsWrite(() => importSettings(settingsExport, buildApprovalGateWriteProof(proof)));
      const normalizedPayload = normalizeSettingsPayload(payload);
      applyLoadedSettingsPayload(normalizedPayload);
      setActionMessage("Settings imported.");
      setActionMessageKind("success");
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "Unable to import settings.");
      setActionMessageKind("error");
      throw error;
    } finally {
      setImportingSettings(false);
    }
  }, [applyLoadedSettingsPayload, performSettingsWrite]);

  const executeResetSettings = useCallback(async (proof?: SettingsSaveProofCredentials) => {
    setResettingSettings(true);
    setActionMessage(null);
    try {
      const payload = await performSettingsWrite(() => resetSettings(buildApprovalGateWriteProof(proof)));
      const normalizedPayload = normalizeSettingsPayload(payload);
      applyLoadedSettingsPayload(normalizedPayload);
      setActionMessage("Settings reset to defaults.");
      setActionMessageKind("success");
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "Unable to reset settings.");
      setActionMessageKind("error");
      throw error;
    } finally {
      setResettingSettings(false);
    }
  }, [applyLoadedSettingsPayload, performSettingsWrite]);

  const handleProofModalConfirm = useCallback(async (proof: SettingsSaveProofCredentials) => {
    if (pendingProofAction === null) {
      return;
    }
    setProofModalPending(true);
    setProofModalError(null);
    try {
      if (pendingProofAction.kind === "save") {
        await executeSave(proof, pendingProofAction.scope);
      } else if (pendingProofAction.action === "import-settings") {
        if (pendingProofAction.importExport === undefined) {
          throw new Error("Missing settings import payload.");
        }
        await executeImportSettings(pendingProofAction.importExport, proof);
      } else if (pendingProofAction.action === "reset-settings") {
        await executeResetSettings(proof);
      } else {
        await executeMaintenanceWithProof(pendingProofAction.action, proof);
      }
      setupGateRevertRef.current = null;
      setProofModalOpen(false);
      setPendingProofAction(null);
    } catch (error) {
      setProofModalError(error instanceof Error ? error.message : "Unable to continue.");
    } finally {
      setProofModalPending(false);
    }
  }, [pendingProofAction, executeSave, executeImportSettings, executeResetSettings, executeMaintenanceWithProof]);

  const handleSave = useCallback(() => {
    if (draft === null || watchBannerBusy) {
      return;
    }
    const savedGateConfig = savedSettingsRef.current?.approval_gate ?? null;
    const proofKind = resolveSettingsSaveProofKind({
      savedGateEnabled: savedGateConfig?.enabled === true,
      wasConfigured: savedGateConfig?.configured === true,
      draftGateEnabled: approvalGateEnabled,
      changingPassword: false,
    });
    // A presentation-only change bypasses the settings gate on the daemon, so
    // it never needs the save-proof modal.
    if (requiresSettingsSaveProof(proofKind) && !isPresentationOnlyChange(draft, savedSettingsRef.current)) {
      openProofModal(proofKind!, { kind: "save" });
      return;
    }
    void executeSave();
  }, [approvalGateEnabled, draft, executeSave, openProofModal, watchBannerBusy]);

  const handleOpenPasswordChangeModal = useCallback((mode: "change-password" | "setup-gate" = "change-password") => {
    if (mode === "setup-gate") {
      // The gate can only store a password while it is on, so first-time
      // setup marks the draft enabled; the saved result turns the toggle on.
      setupGateRevertRef.current = { enabled: approvalGateEnabled, gate: draft?.approval_gate };
      setApprovalGateEnabled(true);
      setDraft((value) =>
        value === null
          ? value
          : applyApprovalGateDraft(value, {
            enabled: true,
            cooldown_seconds: approvalGateCooldown,
            strict_all_decisions: approvalGateStrictAllDecisions,
          })
      );
    }
    openProofModal(mode, { kind: "save", scope: mode === "setup-gate" ? "approval-gate" : "all" });
  }, [openProofModal, approvalGateEnabled, approvalGateCooldown, approvalGateStrictAllDecisions, draft]);

  const handleRequestRevokeCooldown = useCallback(() => {
    openProofModal("maintenance", { kind: "maintenance", action: "revoke-cooldown" });
  }, [openProofModal]);

  const handleRequestDisableTotp = useCallback(() => {
    openProofModal("maintenance", { kind: "maintenance", action: "disable-totp" });
  }, [openProofModal]);

  const handleStartTotpEnrollment = useCallback(async () => {
    if (!totpActionPassword.trim()) {
      setTotpActionError("Enter your approval password to continue.");
      return;
    }
    setTotpActionPending("enroll");
    setTotpActionError(null);
    try {
      const payload = await enrollApprovalGateTotp(
        totpActionPassword,
        approvalGateTotpDeviceLabel.trim() || "local-device"
      );
      const normalizedPayload = normalizeSettingsPayload(payload);
      const gate = normalizedPayload.settings.approval_gate;
      setState({ kind: "ready", payload: normalizedPayload });
      setDraft(normalizedPayload.settings);
      savedSettingsRef.current = normalizedPayload.settings;
      if (gate !== undefined) {
        setApprovalGateEnabled(gate.enabled);
        setApprovalGateCooldown(gate.cooldown_seconds);
        setApprovalGateStrictAllDecisions(gate.strict_all_decisions);
        onApprovalGateChange?.(gate);
      }
      setTotpEnrollment(payload.enrollment ?? null);
      setTotpSetupStep("scan");
      setTotpSetupOpen(payload.enrollment !== undefined && payload.enrollment !== null);
      setActionMessage("Scan the QR code, then enter a live code from your app.");
      setActionMessageKind("success");
    } catch (error) {
      setTotpActionError(error instanceof Error ? error.message : "Unable to start TOTP enrollment.");
    } finally {
      setTotpActionPending(null);
    }
  }, [totpActionPassword, approvalGateTotpDeviceLabel, onApprovalGateChange]);

  const handleVerifyTotpEnrollment = useCallback(async () => {
    if (!totpActionPassword.trim()) {
      setTotpActionError("Enter your approval password to continue.");
      return;
    }
    if (!approvalGateTotpCode.trim()) {
      setTotpActionError("Enter the six-digit code from your authenticator app.");
      return;
    }
    setTotpActionPending("verify");
    setTotpActionError(null);
    try {
      const payload = await verifyApprovalGateTotp(totpActionPassword, approvalGateTotpCode);
      const normalizedPayload = normalizeSettingsPayload(payload);
      const gate = normalizedPayload.settings.approval_gate;
      setState({ kind: "ready", payload: normalizedPayload });
      setDraft(normalizedPayload.settings);
      savedSettingsRef.current = normalizedPayload.settings;
      if (gate !== undefined) {
        setApprovalGateEnabled(gate.enabled);
        setApprovalGateCooldown(gate.cooldown_seconds);
        setApprovalGateStrictAllDecisions(gate.strict_all_decisions);
        onApprovalGateChange?.(gate);
      }
      setApprovalGateTotpCode("");
      setTotpActionPassword("");
      setTotpEnrollment(null);
      setTotpSetupOpen(false);
      setTotpSetupStep("confirm");
      setActionMessage("Authenticator app connected.");
      setActionMessageKind("success");
    } catch (error) {
      setTotpActionError(error instanceof Error ? error.message : "Unable to verify TOTP.");
    } finally {
      setTotpActionPending(null);
    }
  }, [totpActionPassword, approvalGateTotpCode, onApprovalGateChange]);

  const handlePulseSettingsPayload = useCallback((payload: GuardPulseSettingsPayload) => {
    // A committed Pulse mutation can return only its gate when settings projection fails.
    const nextGate = "settings" in payload ? normalizeSettingsPayload(payload).settings.approval_gate : payload.approval_gate;
    if (!nextGate) throw new Error("Pulse settings unavailable.");
    setState((current) => current.kind === "ready"
      ? { ...current, payload: { ...current.payload, settings: { ...current.payload.settings, approval_gate: nextGate } } }
      : current);
    setDraft((current) => current ? { ...current, approval_gate: nextGate } : current);
    savedSettingsRef.current = savedSettingsRef.current
      ? { ...savedSettingsRef.current, approval_gate: nextGate }
      : savedSettingsRef.current;
    setApprovalGateEnabled(nextGate.enabled);
    setApprovalGateCooldown(nextGate.cooldown_seconds);
    setApprovalGateStrictAllDecisions(nextGate.strict_all_decisions);
    onApprovalGateChange?.(nextGate);
  }, [onApprovalGateChange]);

  const handleDisableTotp = useCallback(async () => {
    handleRequestDisableTotp();
  }, [handleRequestDisableTotp]);

  const handleClearApprovals = useCallback(async () => {
    if (!(await requestConfirmation({
      title: "Clear all saved approvals?",
      description: "Guard will ask again for every action it previously approved. Pending reviews and evidence are kept.",
      confirmLabel: "Clear approvals",
      tone: "destructive",
    }))) {
      return;
    }
    const savedGateEnabled = savedSettingsRef.current?.approval_gate?.enabled === true;
    if (savedGateEnabled) {
      openProofModal("maintenance", { kind: "maintenance", action: "clear-approvals" });
      return;
    }
    setClearingApprovals(true);
    setActionMessage(null);
    void clearPolicy({ all: true })
      .then(() => {
        setActionMessage("Saved approvals cleared. Guard will ask again for future matching actions.");
        setActionMessageKind("success");
      })
      .catch((error: unknown) => {
        setActionMessage(error instanceof Error ? error.message : "Unable to clear approvals.");
        setActionMessageKind("error");
      })
      .finally(() => {
        setClearingApprovals(false);
      });
  }, [openProofModal, requestConfirmation]);

  const handleClearReviewQueue = useCallback(async () => {
    if (!(await requestConfirmation({
      title: "Clear the pending review queue?",
      description: "Waiting items are removed without recording an allow or block decision.",
      confirmLabel: "Clear review queue",
      tone: "destructive",
    }))) {
      return;
    }
    const savedGateEnabled = savedSettingsRef.current?.approval_gate?.enabled === true;
    if (savedGateEnabled) {
      openProofModal("maintenance", { kind: "maintenance", action: "clear-queue" });
      return;
    }
    setClearingReviewQueue(true);
    setActionMessage(null);
    void clearReviewQueue(buildClearReviewQueuePayload({}))
      .then((result) => {
        setActionMessage(`Review queue cleared. Removed ${result.cleared} pending ${result.cleared === 1 ? "item" : "items"}.`);
        setActionMessageKind("success");
      })
      .catch((error: unknown) => {
        setActionMessage(error instanceof Error ? error.message : "Unable to clear review queue.");
        setActionMessageKind("error");
      })
      .finally(() => {
        setClearingReviewQueue(false);
      });
  }, [openProofModal, requestConfirmation]);

  const handleClearEvidence = useCallback(async () => {
    if (!(await requestConfirmation({
      title: "Clear the evidence log permanently?",
      description: "Local audit history on this machine is deleted. This cannot be undone.",
      confirmLabel: "Clear evidence",
      tone: "destructive",
    }))) return;
    setClearingEvidence(true);
    setActionMessage(null);
    try {
      await clearEvidence();
      setActionMessage("Evidence log cleared.");
      setActionMessageKind("success");
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "Unable to clear evidence.");
      setActionMessageKind("error");
    } finally {
      setClearingEvidence(false);
    }
  }, [requestConfirmation]);

  const handleExportDiagnostics = useCallback(async () => {
    setExporting(true);
    setActionMessage(null);
    try {
      const blob = await exportDiagnostics();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `guard-diagnostics-${Date.now()}.json`;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
      setActionMessage("Diagnostics exported.");
      setActionMessageKind("success");
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "Unable to export diagnostics.");
      setActionMessageKind("error");
    } finally {
      setExporting(false);
    }
  }, []);

  const handleRepairApprovalCenter = useCallback(async () => {
    if (!(await requestConfirmation({
      title: "Repair the approval center?",
      description: "Guard clears stale approval-center discovery state so approval links resolve again. A healthy background service and pending approvals are preserved.",
      confirmLabel: "Repair",
    }))) return;
    setRepairing(true);
    setActionMessage(null);
    try {
      const result = await repairApprovalCenter();
      const cleared = Array.isArray(result?.cleared)
        ? result.cleared.filter((code): code is string => typeof code === "string")
        : [];
      setActionMessage(resolveRepairApprovalCenterMessage(cleared));
      setActionMessageKind("success");
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "Unable to repair approval center.");
      setActionMessageKind("error");
    } finally {
      setRepairing(false);
    }
  }, [requestConfirmation]);

  const handleExportSettings = useCallback(async () => {
    setExportingSettings(true);
    setActionMessage(null);
    try {
      const exported = await exportSettings();
      const blob = new Blob([JSON.stringify(exported, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `guard-settings-${Date.now()}.json`;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
      setActionMessage("Settings exported.");
      setActionMessageKind("success");
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "Unable to export settings.");
      setActionMessageKind("error");
    } finally {
      setExportingSettings(false);
    }
  }, []);

  const handleImportSettingsClick = useCallback(() => {
    settingsImportInputRef.current?.click();
  }, []);

  const handleImportSettingsFile = useCallback(async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    setActionMessage(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as GuardSettingsExport;
      const savedGateEnabled = savedSettingsRef.current?.approval_gate?.enabled === true;
      if (savedGateEnabled) {
        openProofModal("maintenance", {
          kind: "maintenance",
          action: "import-settings",
          importExport: parsed,
        });
        return;
      }
      await executeImportSettings(parsed);
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "Unable to import settings.");
      setActionMessageKind("error");
    }
  }, [executeImportSettings, openProofModal]);

  const handleResetSettings = useCallback(async () => {
    if (!(await requestConfirmation({
      title: "Reset all local Guard settings to defaults?",
      description: "Protection rules, notifications, and approval-gate preferences return to factory values on this machine. This cannot be undone.",
      confirmLabel: "Reset settings",
      tone: "destructive",
    }))) return;
    const savedGateEnabled = savedSettingsRef.current?.approval_gate?.enabled === true;
    if (savedGateEnabled) {
      openProofModal("maintenance", { kind: "maintenance", action: "reset-settings" });
      return;
    }
    try {
      await executeResetSettings();
    } catch {
      // executeResetSettings already surfaces the error message.
    }
  }, [executeResetSettings, openProofModal, requestConfirmation]);

  const handleSetupNotifications = useCallback(async () => {
    setSettingUpNotifications(true);
    setActionMessage(null);
    try {
      const result = await setupDesktopNotifications();
      setNotificationSetup(result);
      if (!result.supported) {
        setActionMessage("Desktop notification setup is not available on this OS.");
        setActionMessageKind("error");
      } else if (result.settings_opened) {
        setActionMessage("Notification settings opened. Turn on alerts and sounds for Guard.");
        setActionMessageKind("success");
      } else {
        setActionMessage(
          "We could not open Settings automatically. Open System Settings > Notifications and allow alerts for Guard."
        );
        setActionMessageKind("success");
      }
    } catch (error) {
      setActionMessage(error instanceof Error ? error.message : "Unable to set up notifications.");
      setActionMessageKind("error");
    } finally {
      setSettingUpNotifications(false);
    }
  }, []);

  if (state.kind === "loading") {
    return (
      <div className="space-y-4">
        <div className="guard-skeleton h-10 w-64" />
        <div className="guard-skeleton h-72 w-full" />
      </div>
    );
  }
  if (state.kind === "error" || draft === null) {
    return <EmptyState title="Settings are unavailable" body={state.kind === "error" ? state.message : "Guard did not return editable settings."} tone="teach" />;
  }

  const consequenceSummary = buildConsequenceSummary(draft);
  const selectedPosture = currentProtectionPosture(draft);
  const resolvedPresentation = resolveSettingsPresentation(draft);
  const protectionCapabilities: GuardProtectionCapability[] = state.kind === "ready"
    ? (state.payload.protection_capabilities ?? [])
    : [];
  const watchBanner = settingsWatchBannerModel(draft, protectionCapabilities);
  const searchMatches = filterSettingsBySearch(searchQuery);
  const hasSearch = searchQuery.trim().length > 0;
  const riskSearchMatches = searchMatches.filter((m) => m.section === "risk");
  const visibleRiskControls = hasSearch
    ? riskControls.filter((rc) => riskSearchMatches.some((m) => m.key === rc.key))
    : riskControls;

  return (
    <div className="flex min-h-[calc(100dvh-11rem)] flex-col gap-6">
      {contextOnly ? (
        <ContextAssistanceSettings workspace value={draft.context_assistance} savedValue={state.payload.settings.context_assistance}
          gate={state.payload.settings.approval_gate ?? null}
          locked={(draft.managed_locked_settings ?? []).some((key) => key === "context_assistance" || key.startsWith("context_assistance."))}
          disabled={saving || proofModalOpen} onChange={handleContextAssistanceChange}
          onStopped={handleContextAssistanceStopped} onBusyChange={setContextAssistanceBusy}
          onSelectionChanged={handleCigarSelectionChanged}
          data={<ContextDataRepairPanel savedEnabled={Boolean(state.payload.settings.context_assistance?.enabled)}
            disabled={saving || proofModalOpen} onStopped={handleContextAssistanceStopped} onBusyChange={setContextAssistanceBusy} />} />
      ) : <>
      <WorkspacePageHeader
        eyebrow="This machine"
        title="Protection"
        description="Guard stops dangerous actions automatically. Choose how blocked requests are handled in Approval gate."
      />
      {watchBanner !== null ? (
        <WatchProtectionBanner
          model={watchBanner}
          onTurnedOn={handleProtectionTurnedOn}
          onBusyChange={setWatchBannerBusy}
          disabled={saving || proofModalOpen}
        />
      ) : null}

      <div className="relative">
        <HiMiniMagnifyingGlass className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" aria-hidden="true" />
        <input
          id="settings-search"
          name="settings-search"
          type="search"
          value={searchQuery}
          onChange={handleSearchChange}
          placeholder="Search settings..."
          aria-label="Search settings"
          className="w-full rounded-xl border border-slate-200 bg-white py-2.5 pl-9 pr-4 text-sm text-brand-dark placeholder:text-slate-400 focus:border-brand-blue focus:outline-none focus:ring-2 focus:ring-brand-blue/20"
        />
      </div>

      {hasSearch && searchMatches.length === 0 && (
        <p className="text-sm text-slate-500">No settings match your search.</p>
      )}

      {hasSearch && searchMatches.some((match) => match.key === "harness_postures") ? (
        <button
          type="button"
          onClick={() => {
            setSearchQuery("");
            handleTabChange("apps");
          }}
          data-testid="settings-search-open-apps"
          className="flex min-h-11 w-full items-center justify-between rounded-xl border border-slate-100 bg-white px-4 py-3 text-left text-sm font-medium text-brand-dark hover:border-brand-blue/30"
        >
          Protection by app
          <span className="text-xs font-semibold text-brand-blue">Open the Apps tab</span>
        </button>
      ) : null}

      {hasSearch && riskSearchMatches.length > 0 && (
        <div className="rounded-xl border border-slate-100 p-4">
          <SectionLabel>Matching fine-tuning rules</SectionLabel>
          {!isFineTuningEditable(draft.security_level) ? (
            <div className="mt-3">
              <FineTuningPresetBanner
                securityLevel={draft.security_level}
                posture={selectedPosture}
                onSwitchToCustom={handleSwitchToCustomFineTuning}
              />
            </div>
          ) : null}
          <div className="mt-3 divide-y divide-slate-100 border-t border-slate-100">
            {visibleRiskControls.map((risk) => (
              <RiskControlRow
                key={risk.key}
                risk={risk}
                value={draft.risk_actions[risk.key] ?? "require-reapproval"}
                disabled={!isFineTuningEditable(draft.security_level)}
                onChange={handleRiskActionChange(risk.key)}
                showConsequence
              />
            ))}
          </div>
        </div>
      )}

      <div className="flex min-h-0 flex-1 flex-col">
      <SettingsSectionShell
        activeTab={activeTab}
        onTabChange={handleTabChange}
        intro={
          !hasSearch && activeTab === "protection" && consequenceSummary ? (
            <div className="rounded-xl border border-brand-blue/10 bg-brand-blue/[0.03] p-4">
              <div className="flex items-start gap-3">
                <HiMiniShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-brand-blue" aria-hidden="true" />
                <div>
                  <SectionLabel>What to expect</SectionLabel>
                  <p className="mt-1 text-sm text-slate-500">{consequenceSummary}</p>
                </div>
              </div>
            </div>
          ) : null
        }
      >
        {activeTab === "protection" && (
          <div className="flex min-h-0 flex-1 flex-col space-y-6">
            <SettingsFormSection
              title="Protection"
              description={consequenceSummary}
            >
              <ProtectionPosturePanel
                posture={selectedPosture}
                customRules={draft.security_level === "custom"}
                capabilities={protectionCapabilities}
                disabledPostures={lockedProtectionPostures(draft)}
                onPostureChange={handleProtectionPostureChange}
              />
            </SettingsFormSection>

            {protectionCapabilities.length > 0 ? (
              <SettingsFormSection
                title="Protection by app"
                description="Apps follow the machine setting unless you choose otherwise."
              >
                <HarnessPostureSummaryCard
                  settings={draft}
                  capabilities={protectionCapabilities}
                  onOpenApps={() => handleTabChange("apps")}
                />
              </SettingsFormSection>
            ) : null}

            <SettingsFormSection title="CIGAR" description="Gives your AI app the project files that match what you ask.">
              <div className="flex flex-wrap items-center justify-between gap-3 py-4">
                <p className="max-w-xl text-sm text-slate-500">Turn it on, pick project folders and choose which AI apps use it on the CIGAR page.</p>
                <a className="inline-flex min-h-11 items-center rounded-lg border border-slate-200 px-4 text-sm font-semibold text-brand-dark hover:bg-slate-50"
                  href={guardAwareHref("/cigar")} onClick={(event) => { if (onNavigate) navigateFromAnchor(event, "/cigar", { onNavigate }); }}>Open CIGAR</a>
              </div>
            </SettingsFormSection>

            <SettingsFormSection title="Timing and features">
              <div className="space-y-4 py-3">
                <SettingsSelectRow
                  label="Presentation mode"
                  description="Choose whether Guard leads with clear everyday explanations or opens with technical detail. This never changes protection or enforcement."
                  value={resolvedPresentation.value}
                  onChange={handlePresentationModeChange}
                  options={presentationModeOptions}
                  disabled={!resolvedPresentation.writable}
                />
                <p className="guard-settings-caption -mt-2 text-slate-500">
                  {presentationModeStatus(resolvedPresentation)}
                </p>
                <div>
                  <label htmlFor="approval-wait" className="guard-settings-body font-medium text-brand-dark">
                    How long to wait for your answer
                  </label>
                  <p className="guard-settings-caption text-slate-500">
                    Seconds before Guard returns control to your AI app
                  </p>
                  <input
                    id="approval-wait"
                    type="number"
                    min={0}
                    max={600}
                    value={draft.approval_wait_timeout_seconds}
                    onChange={handleTimeoutChange}
                    className="mt-2 min-h-11 w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm text-brand-dark focus:border-brand-blue focus:outline-none focus:ring-1 focus:ring-brand-blue/20"
                  />
                </div>
                <SettingsToggleRow
                  label="Telemetry"
                  description="Share anonymized usage to improve Guard."
                  checked={draft.telemetry}
                  onChange={handleTelemetryToggle}
                />
                <SettingsToggleRow
                  label="Cloud sync"
                  description="Sync receipts and policy with Guard Cloud when connected."
                  checked={draft.sync}
                  onChange={handleSyncToggle}
                />
                <CloudReviewSettings />
                <SettingsSelectRow
                  label="Cloud receipt privacy"
                  description="Choose how much command detail Guard includes when syncing receipts. Secrets are always removed."
                  value={draft.receipt_redaction_level}
                  onChange={handleStringChange("receipt_redaction_level")}
                  options={[
                    { value: "full", label: "Fully redacted - metadata only" },
                    { value: "partial", label: "Partially redacted - hide paths and package names" },
                    { value: "none", label: "Detailed - include commands, paths, hosts, and packages" },
                  ]}
                />
                <SettingsToggleRow
                  label="Billing features"
                  description="Enable paid supply-chain and blocked-install analytics."
                  checked={draft.billing}
                  onChange={handleBillingToggle}
                />
                {perfSnapshot !== null && perfSnapshot.cloud_state === "local_only" && draft.billing ? (
                  <p className="guard-settings-caption -mt-1 text-slate-500">
                    Billing features require a cloud connection. Connect this machine to access paid features.
                  </p>
                ) : null}
              </div>
            </SettingsFormSection>
          </div>
        )}

        {activeTab === "apps" && (
          <div className="flex min-h-0 flex-1 flex-col space-y-6">
            {protectionCapabilities.length > 0 ? (
              <SettingsFormSection
                title="Protection by app"
                description="Choose the level each app runs at. Watch records instead of stopping, so use it only while debugging one app."
              >
                <HarnessPostureManager
                  settings={draft}
                  capabilities={protectionCapabilities}
                  onSettingsChange={setDraftSettings}
                  onChangeTab={handleTabChange}
                />
              </SettingsFormSection>
            ) : (
              <EmptyState
                title="No apps to protect yet"
                body="Guard lists your apps here once it detects them. Run an app such as Codex, Claude Code, or Cursor and come back."
                tone="teach"
              />
            )}
          </div>
        )}

        {activeTab === "approval" && (
          <div className="flex min-h-0 flex-1 flex-col space-y-4">
            <div ref={approvalSetupRef} role="region" tabIndex={-1} aria-label="Local approval setup" className="scroll-mt-24 rounded-xl focus-visible:outline-2 focus-visible:outline-brand-blue sm:scroll-mt-4">
            {returnToExtensions ? <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-brand-dark">Local approval</h2>
                <p className="mt-1 text-sm text-slate-600">{hasUnsavedChanges(savedSettingsRef.current, draft)
                  ? "Save your changes before returning to Extensions."
                  : savedSettingsRef.current?.approval_gate?.enabled && savedSettingsRef.current?.approval_gate?.configured
                    ? "Local approval is ready. Return to Extensions to finish setup."
                    : "Set a password here, then return to Extensions. Guard Cloud is not required."}</p>
              </div>
              <ActionButton variant="outline" disabled={saving || proofModalPending || hasUnsavedChanges(savedSettingsRef.current, draft)} onClick={() => commitDashboardLocation(guardAwareHref("/extensions"))}>Back to Extensions</ActionButton>
            </div> : null}
            <ApprovalGateCard
              enabled={approvalGateEnabled}
              gateConfig={draft.approval_gate ?? null}
              savedGateConfig={savedSettingsRef.current?.approval_gate ?? null}
              totpCode={approvalGateTotpCode}
              totpDeviceLabel={approvalGateTotpDeviceLabel}
              strictAllDecisions={approvalGateStrictAllDecisions}
              cooldownSeconds={approvalGateCooldown}
              totpEnrollment={totpEnrollment}
              totpSetupOpen={totpSetupOpen}
              totpSetupStep={totpSetupStep}
              totpActionPassword={totpActionPassword}
              totpActionPending={totpActionPending}
              totpActionError={totpActionError}
              onToggle={handleApprovalGateToggle}
              onOpenPasswordChangeModal={handleOpenPasswordChangeModal}
              onTotpCodeChange={handleApprovalGateTotpCode}
              onTotpDeviceLabelChange={handleApprovalGateTotpDeviceLabel}
              onTotpActionPasswordChange={handleTotpActionPasswordChange}
              onOpenTotpSetup={handleOpenTotpSetup}
              onCloseTotpSetup={handleCloseTotpSetup}
              onStrictAllDecisionsChange={handleApprovalGateStrictAllDecisions}
              onCooldownChange={handleApprovalGateCooldownChange}
              onStartTotpEnrollment={handleStartTotpEnrollment}
              onVerifyTotpEnrollment={handleVerifyTotpEnrollment}
              onDisableTotp={handleDisableTotp}
              onRevokeCooldown={handleRequestRevokeCooldown}
              pulseSettings={
                <PulseSettingsPanel
                  gateConfig={draft.approval_gate ?? null}
                  savedGateConfig={savedSettingsRef.current?.approval_gate ?? null}
                  onSettingsPayload={handlePulseSettingsPayload}
                  refreshRequired={pulseRefreshRequired}
                  onRefreshRequired={requirePulseRefresh}
                  onSetupOpenChange={setPulseSetupOpen}
                />
              }
            />
            </div>
            <SettingsFormSection
              title="When Guard blocks a request"
              description="Applies to every harness. Blocked actions stay blocked in either mode."
            >
              <fieldset className="space-y-3 py-3">
                <legend className="sr-only">Blocked request behavior</legend>
                {[
                  { value: "safe-alternative", label: "Find a safe alternative (default)", description: "The agent receives the block reason and continues with a permitted approach. No approval prompt opens. Guard still saves the block in the inbox." },
                  { value: "ask", label: "Ask me for approval", description: "Pause for an approval questionnaire in the harness or Guard. Decisions that require review can be approved; hard blocks stay blocked." },
                ].map((option) => (
                  <label key={option.value} className="flex cursor-pointer items-start gap-3 rounded-lg px-2 py-2 hover:bg-slate-50 focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-brand-blue">
                    <input
                      type="radio"
                      name="blocked-request-mode"
                      value={option.value}
                      checked={(draft.blocked_request_mode ?? "safe-alternative") === option.value}
                      onChange={handleStringChange("blocked_request_mode")}
                      className="mt-1 h-4 w-4 shrink-0 accent-brand-blue"
                    />
                    <span>
                      <span className="block text-sm font-medium text-brand-dark">{option.label}</span>
                      <span className="mt-1 block text-sm text-slate-600">{option.description}</span>
                    </span>
                  </label>
                ))}
              </fieldset>
            </SettingsFormSection>
            {draft.blocked_request_mode === "ask" && <SettingsFormSection
              title="Where Guard asks"
              description="This only chooses the surface for Ask once. It does not change what Guard stops."
            >
              <div className="space-y-4 py-3">
                <SettingsSelectRow
                  label="Ask surface"
                  description="In the app when possible, always in Guard, or never open a browser."
                  value={draft.approval_surface_policy}
                  onChange={handleStringChange("approval_surface_policy")}
                  options={surfacePolicyOptions}
                />
                {draft.approval_surface_policy === "attention-aware" && (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="block">
                      <span className="text-sm font-medium text-brand-dark">Browser delay (seconds)</span>
                      <input
                        type="number"
                        min={0}
                        max={120}
                        value={draft.approval_browser_delay_seconds}
                        onChange={handleNumberChange("approval_browser_delay_seconds")}
                        className="mt-2 min-h-11 w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm"
                      />
                    </label>
                  </div>
                )}
              </div>
            </SettingsFormSection>}
          </div>
        )}

        {activeTab === "notifications" && (
          <div className="flex min-h-0 flex-1 flex-col space-y-4">
            <NotificationSetupCard
              result={notificationSetup}
              settingUp={settingUpNotifications}
              onSetup={handleSetupNotifications}
            />
            <SettingsActionMessage message={actionMessage} kind={actionMessageKind} />
          </div>
        )}

        {activeTab === "rules" && (
          <div className="flex min-h-0 flex-1 flex-col space-y-6">
            {!isFineTuningEditable(draft.security_level) ? (
              <FineTuningPresetBanner
                securityLevel={draft.security_level}
                posture={selectedPosture}
                onSwitchToCustom={handleSwitchToCustomFineTuning}
              />
            ) : null}
            <SettingsFormSection
              title="Risky action types"
              description={resolveFineTuningSectionDescription(draft.security_level)}
            >
              <div className={`space-y-1 ${!isFineTuningEditable(draft.security_level) ? "opacity-60" : ""}`}>
                {riskControls.map((risk) => (
                  <RiskControlRow
                    key={risk.key}
                    risk={risk}
                    value={draft.risk_actions[risk.key] ?? "require-reapproval"}
                    disabled={!isFineTuningEditable(draft.security_level)}
                    onChange={handleRiskActionChange(risk.key)}
                    showConsequence={isFineTuningEditable(draft.security_level)}
                  />
                ))}
                <div className="grid gap-2 border-t border-slate-100 py-3 md:grid-cols-[minmax(0,1fr)_200px] md:items-center">
                  <div>
                    <p className="text-sm font-medium text-brand-dark">Codex reading secret files</p>
                    <p className="text-xs text-slate-500">
                      Only for trusted projects where Codex may read .env or .npmrc without an extra prompt.
                    </p>
                  </div>
                  <SettingSelect
                    label="Codex should"
                    value={
                      draft.harness_risk_actions.codex?.local_secret_read
                      ?? draft.risk_actions.local_secret_read
                      ?? "require-reapproval"
                    }
                    options={actionOptions}
                    onChange={handleCodexSecretReadChange}
                    disabled={!isFineTuningEditable(draft.security_level)}
                  />
                </div>
              </div>
            </SettingsFormSection>

            <details className="group rounded-xl border border-slate-200 bg-slate-50/40 open:bg-white">
              <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-4 rounded-xl px-4 py-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/50 [&::-webkit-details-marker]:hidden">
                <span>
                  <span className="block text-sm font-semibold text-brand-dark">Advanced fallback behavior</span>
                  <span className="mt-0.5 block text-xs leading-relaxed text-slate-500">
                    Decide what happens when Guard has no remembered rule or specific risk match.
                  </span>
                </span>
                <HiMiniChevronDown className="h-5 w-5 shrink-0 text-slate-400 transition-transform group-open:rotate-180" aria-hidden="true" />
              </summary>
              <div className="border-t border-slate-100 px-4 pb-4">
                <div className="grid gap-3 py-4 sm:grid-cols-2">
                  <SettingSelect label="First-time action" value={draft.default_action} options={actionOptions} onChange={handleStringChange("default_action")} />
                  <SettingSelect label="Unknown source" value={draft.unknown_publisher_action} options={actionOptions} onChange={handleStringChange("unknown_publisher_action")} />
                  <SettingSelect label="Changed command" value={draft.changed_hash_action} options={actionOptions} onChange={handleStringChange("changed_hash_action")} />
                  <SettingSelect label="New website or host" value={draft.new_network_domain_action} options={actionOptions} onChange={handleStringChange("new_network_domain_action")} />
                  <SettingSelect label="Nested commands" value={draft.subprocess_action} options={actionOptions} onChange={handleStringChange("subprocess_action")} />
                </div>
                <div className="border-t border-slate-100 py-4">
                  <SettingsToggleRow
                    label="Auto-revert Watch"
                    description="Turn protection back on after 24 hours unless you disable this."
                    checked={(draft.watch_auto_revert_hours ?? 24) > 0}
                    disabled={lockedSetting(draft, "watch_auto_revert_hours")}
                    onChange={handleWatchAutoRevertToggle}
                  />
                </div>
              </div>
            </details>
          </div>
        )}

        {activeTab === "browser" && (
          <BrowserSettings
            askLimit={{
              value: draft.browser_ask_cap,
              locked: lockedSetting(draft, "browser_ask_cap"),
              onChange: handleNumberChange("browser_ask_cap"),
            }}
          />
        )}

        {activeTab === "cloud-actions" && <CloudActionsSettings />}
        {activeTab === "experimental" && (
          <div className="flex min-h-0 flex-1 flex-col space-y-6">
            <SettingsFormSection title="Experimental features" description="Alpha capabilities are opt-in and may change. Stable Guard builds cannot use them.">
              <div className="flex items-start gap-3 py-4">
                <HiMiniBeaker className="mt-0.5 h-5 w-5 shrink-0 text-brand-blue" aria-hidden="true" />
                <div>
                  <p className="font-medium text-brand-dark">Agent Clusters <Badge tone="warning">Alpha</Badge></p>
                  <p className="mt-1 text-sm text-slate-500">Let apps work together on this device or invite others to a Cluster. You choose what to share. Messages between devices are encrypted end to end. HOL can see routing details, but can’t read the messages. A receiving app may send notes to its AI provider.</p>
                </div>
              </div>
              <SettingsToggleRow
                label="Enable Agent Clusters"
                description={draft.network_alpha_eligible === true ? "Off by default. Turning this off cancels unread local shares and disconnects this device from the relay. Encrypted history and separate app permissions stay in place. Pair again to reconnect. To revoke cloud access, open Guard Cloud → Settings → Security → Clusters access." : "Requires an eligible Guard alpha release. Stable builds keep this unavailable."}
                checked={draft.experimental_agent_networks_enabled === true}
                disabled={draft.network_alpha_eligible !== true || saving || proofModalOpen}
                onChange={(checked) => setDraft((current) => current ? { ...current, experimental_agent_networks_enabled: checked } : current)}
              />
              {draft.network_alpha_eligible === true && draft.experimental_agent_networks_enabled === true && (
                state.payload.settings.experimental_agent_networks_enabled === true
                  ? <ActionButton type="button" variant="outline" disabled={saving || proofModalOpen || hasUnsavedChanges(savedSettingsRef.current, draft)}
                      onClick={() => onNavigate ? onNavigate(clusterPath) : commitDashboardLocation(guardAwareHref(clusterPath))}>
                      {joiningCluster ? "Continue to join" : "Open Clusters"}
                    </ActionButton>
                  : <p role="status" className="pb-4 text-sm text-slate-600">{joiningCluster ? "Save settings to continue to your invite." : "Save settings to create or join a Cluster."}</p>
              )}
            </SettingsFormSection>
          </div>
        )}

        {activeTab === "maintenance" && (
          <div className="flex min-h-0 flex-1 flex-col space-y-6">
            <ContextDataRepairPanel savedEnabled={Boolean(state.payload.settings.context_assistance?.enabled)} disabled={saving || proofModalOpen}
              onStopped={handleContextAssistanceStopped} onBusyChange={setContextAssistanceBusy} />
            <SettingsFormSection title="Keep this machine tidy" description="Export, reset, clear history, or fix a broken approval link.">
              <div className="space-y-4 py-3">
                {perfSnapshot !== null ? <DiagnosticsPerfCard snapshot={perfSnapshot} /> : null}
                <input
                  ref={settingsImportInputRef}
                  type="file"
                  accept="application/json,.json"
                  className="sr-only"
                  onChange={handleImportSettingsFile}
                  aria-hidden="true"
                  tabIndex={-1}
                />
                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-3">
                    <div>
                      <p className="text-sm font-semibold text-brand-dark">Clear saved approvals</p>
                      <p className="text-xs text-slate-500">Guard will ask again for every action that was previously approved.</p>
                      <div className="mt-2">
                        <ActionButton onClick={handleClearApprovals} disabled={clearingApprovals} variant="outline">
                          {clearingApprovals ? "Clearing…" : "Clear approvals"}
                        </ActionButton>
                      </div>
                    </div>
                    <div>
                      <p className="text-sm font-semibold text-brand-dark">Clear review queue</p>
                      <p className="text-xs text-slate-500">Removes pending review items only.</p>
                      <div className="mt-2">
                        <ActionButton onClick={handleClearReviewQueue} disabled={clearingReviewQueue} variant="outline">
                          {clearingReviewQueue ? "Clearing…" : "Clear review queue"}
                        </ActionButton>
                      </div>
                    </div>
                    <div>
                      <p className="text-sm font-semibold text-brand-dark">Clear evidence log</p>
                      <p className="text-xs text-slate-500">Permanently removes local audit history.</p>
                      <div className="mt-2">
                        <ActionButton onClick={handleClearEvidence} disabled={clearingEvidence} variant="outline">
                          {clearingEvidence ? "Clearing…" : "Clear evidence"}
                        </ActionButton>
                      </div>
                    </div>
                  </div>
                  <div className="space-y-3">
                    <div>
                      <p className="text-sm font-semibold text-brand-dark">Export settings</p>
                      <p className="text-xs text-slate-500">Download local Guard preferences as JSON.</p>
                      <div className="mt-2">
                        <ActionButton onClick={handleExportSettings} disabled={exportingSettings} variant="secondary">
                          {exportingSettings ? "Exporting…" : "Export settings"}
                        </ActionButton>
                      </div>
                    </div>
                    <div>
                      <p className="text-sm font-semibold text-brand-dark">Import settings</p>
                      <p className="text-xs text-slate-500">Restore preferences from a Guard settings export file.</p>
                      <div className="mt-2">
                        <ActionButton onClick={handleImportSettingsClick} disabled={importingSettings} variant="secondary">
                          {importingSettings ? "Importing…" : "Import settings"}
                        </ActionButton>
                      </div>
                    </div>
                    <div>
                      <p className="text-sm font-semibold text-brand-dark">Export diagnostics</p>
                      <p className="text-xs text-slate-500">Download evidence and runtime details for support.</p>
                      <div className="mt-2">
                        <ActionButton onClick={handleExportDiagnostics} disabled={exporting} variant="secondary">
                          {exporting ? "Exporting…" : "Export diagnostics"}
                        </ActionButton>
                      </div>
                    </div>
                    <div>
                      <p className="text-sm font-semibold text-brand-dark">Reset to defaults</p>
                      <p className="text-xs text-slate-500">Restore factory local settings on this machine.</p>
                      <div className="mt-2">
                        <ActionButton onClick={handleResetSettings} disabled={resettingSettings} variant="outline">
                          {resettingSettings ? "Resetting…" : "Reset settings"}
                        </ActionButton>
                      </div>
                    </div>
                    <div id="approval-center-repair">
                      <p className="text-sm font-semibold text-brand-dark">Repair approval center</p>
                      <p className="text-xs text-slate-500">Use when the approval link fails after Guard restarts.</p>
                      <div className="mt-2">
                        <ActionButton onClick={handleRepairApprovalCenter} disabled={repairing} variant="secondary">
                          {repairing ? "Repairing…" : "Repair"}
                        </ActionButton>
                      </div>
                    </div>
                    <div id="guard-repair">
                      <p className="text-sm font-semibold text-brand-dark">Repair Guard</p>
                      <GuardRepairControl description="Fixes the background service, app hooks, and stale local state when hooks time out or an app stays blocked." />
                    </div>
                    <div id="guard-hook-removal">
                      <GuardHookRemovalPanel />
                    </div>
                  </div>
                </div>
                <SettingsActionMessage message={actionMessage} kind={actionMessageKind} />
              </div>
            </SettingsFormSection>
          </div>
        )}
      </SettingsSectionShell>
      </div>
      </>}

      {(!contextOnly || hasUnsavedChanges(savedSettingsRef.current, draft) || saving || saveSuccess || saveError || proofModalOpen) ? <div
        className="sticky bottom-2 mt-auto rounded-xl border border-slate-200 bg-white/95 p-3 shadow-lg backdrop-blur sm:bottom-4 sm:p-4"
        role="region"
        aria-label={contextOnly ? "Save CIGAR preferences" : "Save settings"}
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <ActionButton onClick={handleSave} disabled={saving || saveSuccess || contextAssistanceBusy || watchBannerBusy}>
              {saveSuccess ? (
                <span className="flex items-center gap-2">
                  <HiMiniCheckCircle className="h-4 w-4" aria-hidden="true" />
                  Saved
                </span>
              ) : saving ? "Saving…" : contextOnly ? "Save CIGAR preferences" : "Save settings"}
            </ActionButton>
            {hasUnsavedChanges(savedSettingsRef.current, draft) && (
              <span className="ml-3 inline-flex items-center gap-1.5 text-xs font-medium text-brand-attention">
                <span className="h-1.5 w-1.5 rounded-full bg-brand-attention" />
                Unsaved changes
              </span>
            )}
          </div>
          {saveSuccess ? (
            <p className="text-sm font-semibold text-emerald-600">Settings saved</p>
          ) : saveError ? (
            <p className="text-sm text-brand-purple">{saveError}</p>
          ) : (
            <p className="hidden text-xs text-slate-500 sm:block">{contextOnly ? "Saving records your choices. Start the runtime after saving. Managed policy may restrict availability." : "Use this for local tuning. Team policy from Guard Cloud may still override some decisions."}</p>
          )}
          <div aria-live="polite" aria-atomic="true" className="sr-only">
            {saveStatusText(saveSuccess, saveError)}
          </div>
        </div>
      </div> : null}

      {proofModalOpen && pendingProofAction !== null ? (
        <SettingsSaveProofModal
          open={proofModalOpen}
          mode={proofModalMode}
          gate={savedSettingsRef.current?.approval_gate ?? null}
          {...resolveSettingsSaveProofModalCopy({
            mode: proofModalMode,
            gateSettingsChanged: hasApprovalGateSettingsChanged(
              savedSettingsRef.current?.approval_gate ?? null,
              approvalGateEnabled,
              approvalGateCooldown,
              approvalGateStrictAllDecisions,
            ),
            maintenanceAction: pendingProofAction.kind === "maintenance"
              ? pendingProofAction.action
              : undefined,
          })}
          error={proofModalError}
          pending={proofModalPending || saving || importingSettings || resettingSettings}
          onCancel={closeProofModal}
          onConfirm={handleProofModalConfirm}
        />
      ) : null}

      {confirmDialog}

      {(pendingMode === "observe" || pendingPosture === "watch") && (
        <div className="guard-fade-in fixed inset-0 z-50 flex items-center justify-center bg-black/30 p-4 backdrop-blur-sm">
          <div className="w-full max-w-sm rounded-2xl border border-brand-attention/15 bg-white p-6 shadow-xl">
            <div className="flex items-start gap-3">
              <span className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-brand-attention/10">
                <HiMiniExclamationTriangle className="h-5 w-5 text-brand-attention" aria-hidden="true" />
              </span>
              <div>
                <h3 className="text-base font-semibold text-brand-dark">Switch to Watch?</h3>
                <p className="mt-2 text-sm text-slate-500">Protection is off. Guard is only recording. Use this only while debugging.</p>
              </div>
            </div>
            <div className="mt-6 flex flex-wrap gap-2">
              <button onClick={confirmModeChange} className="inline-flex min-h-11 items-center rounded-lg bg-brand-attention px-4 text-sm font-semibold text-white transition-colors hover:bg-brand-attention/90">Switch to Watch</button>
              <button onClick={cancelModeChange} className="inline-flex min-h-11 items-center rounded-lg border border-slate-200 bg-white px-4 text-sm font-medium text-brand-dark transition-colors hover:bg-slate-50">Keep protection on</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function SettingsActionMessage(props: { message: string | null; kind: "success" | "error" }) {
  if (props.message === null) {
    return null;
  }
  return (
    <div
      className={`rounded-xl border px-4 py-3 text-sm font-medium ${
        props.kind === "error"
          ? "border-brand-attention/20 bg-brand-attention/[0.04] text-brand-dark"
          : "border-brand-blue/15 bg-brand-blue/[0.04] text-brand-dark"
      }`}
      role={props.kind === "error" ? "alert" : "status"}
    >
      {props.message}
    </div>
  );
}

function DiagnosticsPerfCard(props: { snapshot: GuardRuntimeSnapshot }) {
  const threadCount = props.snapshot.thread_count;
  const daemonPort = props.snapshot.runtime_state?.daemon_port ?? null;
  const startedAt = props.snapshot.runtime_state?.started_at ?? null;
  return (
    <div className="rounded-lg bg-slate-50/80 px-3 py-2">
      <p className="text-xs font-semibold text-brand-dark">Background service</p>
      <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500">
        {threadCount !== undefined && <span>{threadCount} worker threads</span>}
        {daemonPort !== null && <span>Local port {daemonPort}</span>}
        {startedAt !== null && <span>Running since {new Date(startedAt).toLocaleTimeString()}</span>}
      </div>
    </div>
  );
}

function NotificationSetupCard(props: {
  result: GuardNotificationSetupResult | null;
  settingUp: boolean;
  onSetup: () => void;
}) {
  return (
    <div className="rounded-xl border border-brand-blue/15 bg-gradient-to-br from-white to-brand-blue/[0.03] p-5">
      <div className="flex gap-4">
        <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-brand-blue/10 text-brand-blue">
          <HiMiniBellAlert className="h-5 w-5" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1 space-y-4">
          <div>
            <p className="text-sm font-semibold text-brand-dark">Desktop alerts</p>
            <p className="mt-1 max-w-2xl text-sm leading-relaxed text-slate-500">
              When Guard pauses something, a banner helps you respond without hunting for this tab.
            </p>
          </div>
          <ol className="grid gap-2 text-xs text-slate-600 sm:grid-cols-3">
            <li className="rounded-lg bg-white/90 px-3 py-2 ring-1 ring-slate-100">1. Open notification settings.</li>
            <li className="rounded-lg bg-white/90 px-3 py-2 ring-1 ring-slate-100">2. Allow alerts for Guard.</li>
            <li className="rounded-lg bg-white/90 px-3 py-2 ring-1 ring-slate-100">3. Turn on banners and sound.</li>
          </ol>
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-4">
            <div className="flex flex-wrap gap-2">
              {props.result ? (
                <>
                  <Tag tone={props.result.supported ? "blue" : "slate"}>
                    {props.result.supported ? "Supported on this Mac" : "Not supported here"}
                  </Tag>
                  <Tag tone={props.result.preview_sent ? "blue" : "slate"}>
                    {props.result.preview_sent ? "Test alert sent" : "No test alert yet"}
                  </Tag>
                  <Tag tone={props.result.settings_opened ? "blue" : "slate"}>
                    {props.result.settings_opened ? "Settings opened" : "Settings not opened"}
                  </Tag>
                </>
              ) : (
                <Tag tone="slate">Not set up yet</Tag>
              )}
            </div>
            <button
              type="button"
              onClick={props.onSetup}
              disabled={props.settingUp}
              className="inline-flex min-h-9 shrink-0 items-center rounded-lg border border-slate-200 bg-white px-3 text-sm font-semibold text-brand-dark transition-colors hover:border-brand-blue/30 hover:bg-slate-50 disabled:pointer-events-none disabled:opacity-50"
            >
              {props.settingUp ? "Opening…" : "Set up alerts"}
            </button>
          </div>
          {props.result?.guidance ? (
            <p className="text-xs leading-relaxed text-slate-500">{props.result.guidance}</p>
          ) : null}
        </div>
      </div>
    </div>
  );
}

function SettingSelect(props: {
  label: string;
  value: string;
  options: Array<{ value: string; label: string }>;
  onChange: (event: ChangeEvent<HTMLSelectElement>) => void;
  disabled?: boolean;
}) {
  return (
    <label className="block">
      <span className="text-xs font-medium text-slate-500">{props.label}</span>
      <select
        value={props.value}
        onChange={props.onChange}
        disabled={props.disabled}
        className="mt-1 min-h-11 w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-sm text-brand-dark focus:border-brand-blue focus:outline-none focus:ring-1 focus:ring-brand-blue/20 disabled:cursor-not-allowed disabled:opacity-60"
      >
        {props.options.map((option) => (
          <option key={option.value} value={option.value}>{option.label}</option>
        ))}
      </select>
    </label>
  );
}

function SettingNumber(props: {
  label: string;
  value: number;
  min: number;
  max: number;
  suffix: string;
  onChange: (event: ChangeEvent<HTMLInputElement>) => void;
}) {
  const inputId = `setting-${props.label.toLowerCase().replaceAll(" ", "-")}`;
  return (
    <label htmlFor={inputId} className="space-y-2">
      <span className="block text-sm font-medium text-brand-dark">{props.label}</span>
      <span className="flex min-h-11 items-center rounded-lg border border-slate-200 bg-white focus-within:border-brand-blue focus-within:ring-1 focus-within:ring-brand-blue/20">
        <input
          id={inputId}
          type="number"
          min={props.min}
          max={props.max}
          value={props.value}
          onChange={props.onChange}
          className="min-w-0 flex-1 bg-transparent px-3 py-2 text-sm text-brand-dark focus:outline-none"
        />
        <span className="border-l border-slate-100 px-3 text-xs text-slate-500">{props.suffix}</span>
      </span>
    </label>
  );
}

function SettingToggle(props: {
  id: string;
  label: string;
  checked: boolean;
  onChange: (event: ChangeEvent<HTMLInputElement>) => void;
}) {
  return (
    <label htmlFor={props.id} className="flex min-h-10 cursor-pointer items-center justify-between gap-3 rounded-lg border border-slate-100 bg-slate-50/60 px-3 py-2 transition-colors hover:bg-slate-100/60">
      <span className="text-sm text-brand-dark">{props.label}</span>
      <input id={props.id} name={props.id} type="checkbox" checked={props.checked} onChange={props.onChange} className="h-4 w-4 accent-brand-blue" />
    </label>
  );
}

function FineTuningPresetBanner(props: {
  securityLevel: GuardSettings["security_level"];
  posture: ProtectionPosture;
  onSwitchToCustom: () => void;
}) {
  if (isFineTuningEditable(props.securityLevel)) return null;
  const postureLabel = PROTECTION_POSTURE_COPY[props.posture].label;

  return (
    <div
      className="rounded-xl border border-brand-blue/15 bg-brand-blue/[0.04] px-4 py-4 sm:flex sm:items-center sm:justify-between sm:gap-4"
      role="region"
      aria-label="Advanced rules"
    >
      <div className="min-w-0">
        <p className="text-sm font-medium text-brand-dark">
          These rules follow {postureLabel}
        </p>
        <p className="mt-1 text-sm text-slate-500">
          Switch to Custom to change how Guard handles each action type on this machine.
        </p>
      </div>
      <div className="mt-3 w-full shrink-0 sm:mt-0 sm:w-auto">
        <ActionButton onClick={props.onSwitchToCustom}>Use Custom fine-tuning</ActionButton>
      </div>
    </div>
  );
}

type RiskControlRowProps = {
  risk: { key: string; label: string; description: string; consequence?: { example: string; impact: string } | undefined };
  value: string;
  disabled: boolean;
  onChange: (event: ChangeEvent<HTMLSelectElement>) => void;
  showConsequence?: boolean;
};

function RiskControlRow({ risk, value, disabled, onChange, showConsequence }: RiskControlRowProps) {
  return (
    <div className="grid gap-2 py-3 md:grid-cols-[minmax(0,1fr)_200px] md:items-start">
      <div>
        <p className="text-sm font-medium text-brand-dark">{risk.label}</p>
        <p className="text-xs text-slate-500">{risk.description}</p>
        {showConsequence && risk.consequence && (
          <p className="mt-1 text-xs text-slate-400">
            <span className="font-medium">Example:</span> {risk.consequence.example}
          </p>
        )}
        {showConsequence && risk.consequence && (
          <p className="mt-0.5 text-xs text-slate-400">{risk.consequence.impact}</p>
        )}
      </div>
      <SettingSelect label="Guard should" value={value} options={actionOptions} onChange={onChange} disabled={disabled} />
    </div>
  );
}

const cooldownOptions = [
  { value: "0", label: approvalGateCooldownLabel(0) },
  { value: "900", label: approvalGateCooldownLabel(900) },
  { value: "3600", label: approvalGateCooldownLabel(3600) },
];

type ApprovalGateCardProps = {
  enabled: boolean;
  gateConfig: GuardApprovalGatePublicConfig | null;
  savedGateConfig: GuardApprovalGatePublicConfig | null;
  totpCode: string;
  totpDeviceLabel: string;
  strictAllDecisions: boolean;
  cooldownSeconds: number;
  totpEnrollment: GuardApprovalGateTotpEnrollment | null;
  totpSetupOpen: boolean;
  totpSetupStep: TotpSetupStep;
  totpActionPassword: string;
  totpActionPending: "enroll" | "verify" | "disable" | null;
  totpActionError: string | null;
  onToggle: (event: ChangeEvent<HTMLInputElement>) => void;
  onOpenPasswordChangeModal: (mode?: "change-password" | "setup-gate") => void;
  onTotpCodeChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onTotpDeviceLabelChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onTotpActionPasswordChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onOpenTotpSetup: () => void;
  onCloseTotpSetup: () => void;
  onStrictAllDecisionsChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onCooldownChange: (event: ChangeEvent<HTMLSelectElement>) => void;
  onStartTotpEnrollment: () => void;
  onVerifyTotpEnrollment: () => void;
  onDisableTotp: () => void;
  onRevokeCooldown: () => void;
  /** The Yanez Pulse card, shown below the authenticator card. */
  pulseSettings?: ReactNode;
};

function ApprovalGateCard(props: ApprovalGateCardProps) {
  const wasConfigured = props.savedGateConfig?.configured === true;
  const gateActiveOnDevice = props.savedGateConfig?.enabled === true;
  const cooldownActive = props.gateConfig?.cooldown_active === true;
  const cooldownExpiresAt = props.gateConfig?.cooldown_expires_at ?? null;
  const totpEnabled = props.gateConfig?.totp_enabled === true;
  const totpPending = props.gateConfig?.totp_pending === true;
  // Pulse pauses the authenticator: its secret is kept, but no codes are accepted.
  const totpPausedByPulse = props.gateConfig?.pulse_enabled === true;
  const failClosed = props.gateConfig?.fail_closed === true;
  const effectiveCooldownSeconds = effectiveApprovalGateCooldownSeconds(props.cooldownSeconds, totpEnabled);
  const cooldownLabel = cooldownExpiresAt
    ? new Date(cooldownExpiresAt).toLocaleTimeString()
    : null;

  return (
    <div className="space-y-4 rounded-xl border border-slate-100 bg-slate-50/40 p-4">
      <div className="flex items-start justify-between gap-3">
        <div>
          <SettingToggle
            id="settings-approval-gate"
            label="Ask for proof on allow decisions"
            checked={props.enabled}
            onChange={props.onToggle}
          />
          <p className="mt-1 text-xs text-slate-500">
            Use a password before allow or trust changes stick. Turn on strict mode to require proof for block decisions too.
          </p>
        </div>
      </div>

      {failClosed && props.enabled && (
        <div className="rounded-lg border border-brand-purple/20 bg-brand-purple/[0.04] px-3 py-2">
          <p className="text-xs text-brand-purple">
            Guard needs your approval setup fixed before trust or policy changes can continue.
          </p>
        </div>
      )}

      <div className="space-y-3">
        <ApprovalPasswordSection
          wasConfigured={wasConfigured}
          enabled={props.enabled}
          gateActive={gateActiveOnDevice}
          onOpenPasswordChangeModal={props.onOpenPasswordChangeModal}
        />

        <div className="rounded-xl border border-slate-100 bg-white p-4">
          <SectionLabel>Extra checks</SectionLabel>
          <div className="mt-3 space-y-3">
            <SettingToggle
              id="settings-approval-gate-strict"
              label="Also ask before block decisions"
              checked={props.strictAllDecisions}
              onChange={props.onStrictAllDecisionsChange}
            />
            <label className="block">
              <span className="text-xs font-medium text-slate-500">Cooldown after approval</span>
              <select
                id="settings-approval-gate-cooldown"
                value={String(effectiveCooldownSeconds)}
                onChange={props.onCooldownChange}
                disabled={totpEnabled}
                aria-describedby={totpEnabled ? "settings-approval-gate-cooldown-help" : undefined}
                className="mt-1 min-h-9 w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-sm text-brand-dark focus:border-brand-blue focus:outline-none focus:ring-2 focus:ring-brand-blue/20 disabled:cursor-not-allowed disabled:bg-slate-100 disabled:text-slate-500"
              >
                {cooldownOptions.map((opt) => (
                  <option key={opt.value} value={opt.value}>{opt.label}</option>
                ))}
              </select>
              {totpEnabled ? (
                <span id="settings-approval-gate-cooldown-help" className="mt-1 block text-xs leading-5 text-slate-500">
                  Authenticator approvals do not use the password cooldown. Your saved password cooldown applies when Authenticator is off.
                </span>
              ) : null}
            </label>
          </div>
        </div>

        <div className="overflow-hidden rounded-xl border border-brand-blue/15 bg-white">
          <div className="flex items-center justify-between gap-2">
            <div className="px-4 py-3">
              <SectionLabel>Authenticator app</SectionLabel>
              <p className="mt-1 max-w-xl text-xs leading-5 text-slate-500">
                Add a six-digit code from Google Authenticator, 1Password, Authy, or iCloud Passwords for high-risk approvals.
              </p>
            </div>
            <div className="px-4">
              <Tag tone={totpPausedByPulse ? "slate" : totpEnabled ? "green" : totpPending ? "blue" : "slate"}>
                {totpPausedByPulse ? "Paused" : totpEnabled ? "Enabled" : totpPending ? "Pending verification" : "Not connected"}
              </Tag>
            </div>
          </div>
          <div className="border-t border-slate-100 bg-slate-50/50 px-4 py-3">
            {!gateActiveOnDevice && (
              <p className="max-w-xl text-xs leading-5 text-slate-500">
                {wasConfigured
                  ? "Turn on Ask for proof to manage your authenticator."
                  : "Set an approval password first, then connect an authenticator app for high-risk approvals."}
              </p>
            )}
            {gateActiveOnDevice && totpPausedByPulse && (
              <p className="max-w-xl text-xs leading-5 text-slate-500">
                Yanez Pulse is on, so Guard does not accept authenticator codes. An authenticator you already set up is kept and works again when you turn Pulse off.
              </p>
            )}
            {gateActiveOnDevice && !totpPausedByPulse && !totpEnabled && !totpPending && (
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="max-w-xl space-y-1">
                  <p className="text-sm font-medium text-brand-dark">Add a second factor for high-risk approvals.</p>
                  <p className="text-xs text-slate-500">
                    Setup opens a guided flow for password confirmation, then QR scan.
                  </p>
                </div>
                <ActionButton
                  onClick={props.onOpenTotpSetup}
                  disabled={props.totpActionPending !== null}
                  variant="outline"
                >
                  Set up authenticator
                </ActionButton>
              </div>
            )}
            {gateActiveOnDevice && !totpPausedByPulse && totpPending && (
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="max-w-xl space-y-1">
                  <p className="text-sm font-medium text-brand-dark">Finish connecting your authenticator app.</p>
                  <p className="text-xs text-slate-500">
                    Open setup to scan the QR code and enter a live six-digit code.
                  </p>
                </div>
                <ActionButton
                  onClick={props.onOpenTotpSetup}
                  disabled={props.totpActionPending !== null}
                  variant="outline"
                >
                  Continue setup
                </ActionButton>
              </div>
            )}
            {gateActiveOnDevice && totpEnabled && (
              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="max-w-xl text-xs text-slate-500">
                  Disconnecting removes the app code requirement from future high-risk approvals.
                </p>
                <ActionButton
                  onClick={props.onDisableTotp}
                  disabled={props.totpActionPending !== null}
                  variant="outline"
                >
                  {props.totpActionPending === "disable" ? "Disconnecting..." : "Disconnect authenticator"}
                </ActionButton>
              </div>
            )}
            {props.totpActionError !== null && !props.totpSetupOpen && (
              <p className="mt-2 rounded-lg border border-brand-attention/20 bg-brand-attention/[0.04] px-3 py-2 text-xs text-brand-dark">
                {props.totpActionError}
              </p>
            )}
          </div>
          {props.totpSetupOpen && (
            <TotpSetupModal
              step={props.totpSetupStep}
              enrollment={props.totpEnrollment}
              deviceLabel={props.totpDeviceLabel}
              actionPassword={props.totpActionPassword}
              totpCode={props.totpCode}
              pending={props.totpActionPending}
              error={props.totpActionError}
              onActionPasswordChange={props.onTotpActionPasswordChange}
              onDeviceLabelChange={props.onTotpDeviceLabelChange}
              onTotpCodeChange={props.onTotpCodeChange}
              onConfirmPassword={props.onStartTotpEnrollment}
              onVerify={props.onVerifyTotpEnrollment}
              onClose={props.onCloseTotpSetup}
            />
          )}
        </div>

        {props.pulseSettings}

        {cooldownActive && cooldownLabel !== null && (
          <div className="rounded-xl border border-brand-blue/15 bg-brand-blue/[0.04] p-4">
            <SectionLabel>Active cooldown</SectionLabel>
            <p className="mt-1 text-xs text-brand-dark">Cooldown active until {cooldownLabel}</p>
            <div className="mt-3">
              <ActionButton onClick={props.onRevokeCooldown} variant="outline">
                Revoke cooldown
              </ActionButton>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function TotpSetupConfirmStep(props: {
  actionPassword: string;
  pending: "enroll" | "verify" | "disable" | null;
  error: string | null;
  onActionPasswordChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onConfirmPassword: () => void;
}) {
  return (
    <div className="space-y-4 p-6">
      <label className="block">
        <span className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">Approval password</span>
        <input
          type="password"
          autoComplete="current-password"
          value={props.actionPassword}
          onChange={props.onActionPasswordChange}
          onKeyDown={(event) => {
            if (
              event.key === "Enter"
              && props.actionPassword.trim().length > 0
              && props.pending === null
            ) {
              props.onConfirmPassword();
            }
          }}
          className="mt-2 min-h-11 w-full rounded-xl border border-slate-200 bg-white px-3 text-sm text-brand-dark focus:border-brand-blue focus:outline-none focus:ring-2 focus:ring-brand-blue/20"
        />
      </label>
      {props.error !== null && (
        <p className="rounded-xl border border-brand-attention/20 bg-brand-attention/[0.04] px-3 py-2 text-xs text-brand-dark">
          {props.error}
        </p>
      )}
      <ActionButton onClick={props.onConfirmPassword} disabled={props.pending !== null}>
        {props.pending === "enroll" ? "Continuing..." : "Continue"}
      </ActionButton>
    </div>
  );
}

function TotpSetupScanStep(props: {
  enrollment: GuardApprovalGateTotpEnrollment;
  deviceLabel: string;
  actionPassword: string;
  totpCode: string;
  pending: "enroll" | "verify" | "disable" | null;
  error: string | null;
  onActionPasswordChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onDeviceLabelChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onTotpCodeChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onVerify: () => void;
}) {
  return (
    <div className="grid gap-5 p-6 lg:grid-cols-[minmax(0,1fr)_260px]">
      <TotpEnrollmentQrPanel enrollment={props.enrollment} />
      <div className="space-y-4 rounded-2xl border border-slate-100 bg-slate-50/70 p-4">
        <label className="block">
          <span className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">Approval password</span>
          <input
            type="password"
            autoComplete="current-password"
            value={props.actionPassword}
            onChange={props.onActionPasswordChange}
            className="mt-2 min-h-11 w-full rounded-xl border border-slate-200 bg-white px-3 text-sm text-brand-dark focus:border-brand-blue focus:outline-none focus:ring-2 focus:ring-brand-blue/20"
          />
          <p className="mt-1 text-xs text-slate-500">
            Update this if you changed your approval password after starting setup.
          </p>
        </label>
        <label className="block">
          <span className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">Device label</span>
          <input
            type="text"
            value={props.deviceLabel}
            onChange={props.onDeviceLabelChange}
            className="mt-2 min-h-11 w-full rounded-xl border border-slate-200 bg-white px-3 text-sm text-brand-dark focus:border-brand-blue focus:outline-none focus:ring-2 focus:ring-brand-blue/20"
          />
        </label>
        <label className="block">
          <span className="text-xs font-semibold uppercase tracking-[0.18em] text-slate-500">Six-digit code</span>
          <input
            type="text"
            inputMode="numeric"
            pattern="[0-9]*"
            maxLength={6}
            value={props.totpCode}
            onChange={props.onTotpCodeChange}
            onKeyDown={(event) => {
              if (
                event.key === "Enter"
                && props.totpCode.trim().length > 0
                && props.pending === null
              ) {
                props.onVerify();
              }
            }}
            placeholder="123456"
            className="mt-2 min-h-12 w-full rounded-xl border border-slate-200 bg-white px-3 text-center text-lg font-semibold tracking-[0.35em] text-brand-dark focus:border-brand-blue focus:outline-none focus:ring-2 focus:ring-brand-blue/20"
          />
        </label>
        {props.error !== null && (
          <p className="rounded-xl border border-brand-attention/20 bg-brand-attention/[0.04] px-3 py-2 text-xs text-brand-dark">
            {props.error}
          </p>
        )}
        <ActionButton onClick={props.onVerify} disabled={props.pending !== null}>
          {props.pending === "verify" ? "Verifying..." : "Finish setup"}
        </ActionButton>
      </div>
    </div>
  );
}

function TotpSetupModal(props: {
  step: TotpSetupStep;
  enrollment: GuardApprovalGateTotpEnrollment | null;
  deviceLabel: string;
  actionPassword: string;
  totpCode: string;
  pending: "enroll" | "verify" | "disable" | null;
  error: string | null;
  onActionPasswordChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onDeviceLabelChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onTotpCodeChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onConfirmPassword: () => void;
  onVerify: () => void;
  onClose: () => void;
}) {
  const modalRef = useRef<HTMLDivElement>(null);
  useFocusTrap(true, modalRef);
  const isConfirmStep = props.step === "confirm" || props.enrollment === null;
  const stepLabel = isConfirmStep ? "1" : "2";

  return (
    <div
      className="guard-fade-in fixed inset-0 z-50 flex items-center justify-center bg-brand-dark/45 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="Set up authenticator app"
    >
      <div ref={modalRef} className="w-full max-w-3xl overflow-hidden rounded-3xl border border-brand-blue/15 bg-white shadow-2xl">
        <div className="flex items-start justify-between gap-4 border-b border-slate-100 px-6 py-5">
          <div>
            <SectionLabel>Authenticator setup</SectionLabel>
            <p className="mt-2 text-xs font-medium uppercase tracking-[0.16em] text-slate-500">
              Step {stepLabel} of 2
            </p>
            <h3 className="mt-2 text-2xl font-semibold tracking-tight text-brand-dark">
              {resolveTotpSetupModalTitle(isConfirmStep)}
            </h3>
            <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-600">
              {resolveTotpSetupModalDescription(isConfirmStep)}
            </p>
          </div>
          <button
            type="button"
            onClick={props.onClose}
            className="inline-flex h-11 w-11 items-center justify-center rounded-full border border-slate-200 bg-white text-slate-500 transition-colors hover:bg-slate-50 hover:text-brand-dark"
            aria-label="Close authenticator setup"
          >
            <HiMiniXMark className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>
        {isConfirmStep ? (
          <TotpSetupConfirmStep
            actionPassword={props.actionPassword}
            pending={props.pending}
            error={props.error}
            onActionPasswordChange={props.onActionPasswordChange}
            onConfirmPassword={props.onConfirmPassword}
          />
        ) : null}
        {!isConfirmStep && props.enrollment !== null ? (
          <TotpSetupScanStep
            enrollment={props.enrollment}
            deviceLabel={props.deviceLabel}
            actionPassword={props.actionPassword}
            totpCode={props.totpCode}
            pending={props.pending}
            error={props.error}
            onActionPasswordChange={props.onActionPasswordChange}
            onDeviceLabelChange={props.onDeviceLabelChange}
            onTotpCodeChange={props.onTotpCodeChange}
            onVerify={props.onVerify}
          />
        ) : null}
      </div>
    </div>
  );
}
