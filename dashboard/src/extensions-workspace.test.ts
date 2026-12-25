import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { ApprovalProofModal } from "./approval-proof-modal";
import {
  DEFAULT_EXTENSION_DETAIL_URL_STATE,
  extensionDetailHref,
  extensionEffectiveState,
  permissionEffectiveState,
} from "./extension-control-center-model";
import { ExtensionControlApiError, type ExtensionCatalogItem, type EffectiveExtensionControls } from "./extension-controls-api";
import {
  authorityActionErrorMessage,
  buildExtensionMutation,
  ProtectionAuthorityNotice,
  ReviewModal,
  requiresExtensionRecoveryApproval,
} from "./extensions-workspace";
import { fetchResolvedApprovalGate } from "./use-resolved-approval-gate";
import {
  extensionPolicyRadioTabStop,
  isCurrentExtensionPolicyDraft,
  nextExtensionPolicyRadioIndex,
} from "./extension-policy-panel";
import { quickApplyPermissionIds } from "./protection-center/components/quick-apply-toolbar";
import { PatternSearchConsole } from "./protection-center/components/pattern-search-console";
import { catalogReadModelFromCatalog } from "./extension-catalog-v2";

// Every authority action failure maps to plain language with a next step;
// raw protocol codes never reach the operator.
assert.match(
  authorityActionErrorMessage(new ExtensionControlApiError("authority_not_recoverable", 409, "authority_not_recoverable")),
  /state changed underneath it/,
);
assert.match(
  authorityActionErrorMessage(new ExtensionControlApiError("authority_not_recoverable", 409, "authority_not_recoverable")),
  /recover-authority.{0,40}in your terminal/,
);
assert.match(
  authorityActionErrorMessage(new ExtensionControlApiError("authority_recovery_failed", 503, "authority_recovery_failed")),
  /could not verify a fully protected state/,
);
assert.doesNotMatch(
  authorityActionErrorMessage(new ExtensionControlApiError("authority_not_recoverable", 409, "authority_not_recoverable")),
  /authority_not_recoverable/,
);
assert.match(
  authorityActionErrorMessage(
    new ExtensionControlApiError("authority_not_recoverable", 409, "authority_not_recoverable"),
    "& 'C:\\custom install\\hol-guard.exe' command controls recover-authority",
    "powershell",
  ),
  /custom install.*command controls recover-authority.*PowerShell/,
);
const baseEffective: EffectiveExtensionControls = {
  schema_version: "1.0.0", health: "recovery-required", revision: 4, catalog_digest: "a".repeat(64),
  global_lockdown: false, controls: [], failures: [], layers: [],
};
const repairMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: baseEffective,
  approvalGate: { enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(repairMarkup, /Protection needs repair/);
assert.match(repairMarkup, /Repair protection/);
assert.equal((repairMarkup.match(/<button/g) ?? []).length, 1, "a repair offers one button and nothing else to weigh up");
assert.doesNotMatch(repairMarkup, /recover-authority/, "the command stays away until the button was not enough");
const failedRepairMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: baseEffective,
  error: "Guard could not complete this action.",
  approvalGate: { enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(failedRepairMarkup, /hol-guard command controls recover-authority/, "a failed repair adds the terminal way");
assert.match(failedRepairMarkup, /<details/, "the terminal way stays folded behind the button");
assert.match(repairMarkup, /bg-amber-50/, "repair states use the warning treatment");
assert.match(repairMarkup, /bg-brand-blue/, "the primary action uses the brand primary button");

const degradedAckMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "degraded-acknowledged" },
  approvalGate: { enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(degradedAckMarkup, /Protection is limited/);
assert.match(degradedAckMarkup, /command controls recover-authority/);
assert.equal((degradedAckMarkup.match(/<button/g) ?? []).length, 1, "the command has one copy button");
assert.doesNotMatch(degradedAckMarkup, /Repair protection/, "dashboard repair is not offered in a state the daemon refuses");

const unenrolledMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "unenrolled" },
  approvalGate: { enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(unenrolledMarkup, /Finish extension setup/);
assert.match(unenrolledMarkup, /command controls enroll/);
assert.equal((unenrolledMarkup.match(/<button/g) ?? []).length, 1, "the command has one copy button");
assert.match(unenrolledMarkup, /This page updates when it is done/);
assert.doesNotMatch(unenrolledMarkup, /bg-amber-50/, "setup guidance is informational, not a failure");
const windowsUnenrolledMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: {
    ...baseEffective,
    health: "unenrolled",
    terminal_commands: {
      shell: "powershell",
      enroll: "& 'C:\\custom install\\hol-guard.exe' command controls enroll",
      recover_authority: "& 'C:\\custom install\\hol-guard.exe' command controls recover-authority",
    },
  },
  approvalGate: { enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(windowsUnenrolledMarkup, /custom install.*command controls enroll/);
assert.match(windowsUnenrolledMarkup, /Run this in PowerShell/);
assert.doesNotMatch(windowsUnenrolledMarkup, /hol-guard command controls enroll/);

const approvalSetupMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "unenrolled" },
  approvalGate: { enabled: false, configured: false, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(approvalSetupMarkup, /Set up local approval/);
assert.match(approvalSetupMarkup, /Open approval settings/);
assert.match(approvalSetupMarkup, /Guard Cloud is not required/);
assert.doesNotMatch(approvalSetupMarkup, /enrollment|account MFA|Authenticator app|Check again/);
assert.doesNotMatch(approvalSetupMarkup, /Authy/);
assert.doesNotMatch(approvalSetupMarkup, /command controls enroll/);
assert.doesNotMatch(approvalSetupMarkup, /Copy command/);

const disabledApprovalMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "unenrolled" },
  approvalGate: { enabled: false, configured: true, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(disabledApprovalMarkup, /Local approval is off/);
assert.doesNotMatch(disabledApprovalMarkup, /command controls enroll/);

const pendingApprovalMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "unenrolled" },
  approvalGate: null,
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(pendingApprovalMarkup, /Checking approval setup/);
assert.doesNotMatch(pendingApprovalMarkup, /<button/, "a check that runs by itself offers nothing to press");
assert.doesNotMatch(pendingApprovalMarkup, /command controls enroll/);
assert.doesNotMatch(pendingApprovalMarkup, /Copy command/);

const unconfiguredRepairMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: baseEffective,
  approvalGate: { enabled: false, configured: false, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(unconfiguredRepairMarkup, /Protection needs repair/);
assert.match(unconfiguredRepairMarkup, /Set up approval/);
assert.match(unconfiguredRepairMarkup, /local approval is not ready/);
assert.doesNotMatch(unconfiguredRepairMarkup, /Repair protection<\/button>/);
assert.match(unconfiguredRepairMarkup, /recover-authority/, "terminal repair remains the documented fallback");

const disabledGateRepairMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: baseEffective,
  approvalGate: { enabled: false, configured: true, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(disabledGateRepairMarkup, /Set up approval/);
assert.doesNotMatch(disabledGateRepairMarkup, /Repair protection<\/button>/, "a disabled gate cannot supply the repair proof");

const unconfiguredAckMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "degraded-unacknowledged" },
  approvalGate: { enabled: false, configured: false, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(unconfiguredAckMarkup, /Set up approval/);
assert.doesNotMatch(unconfiguredAckMarkup, /Acknowledge limited state<\/button>/);

const unconfiguredAckedMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "degraded-acknowledged" },
  approvalGate: { enabled: false, configured: false, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(unconfiguredAckedMarkup, /Set up approval/);
assert.match(unconfiguredAckedMarkup, /recover-authority/);

const protectedMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "protected" },
  approvalGate: { enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.equal(protectedMarkup, "", "no authority surface renders when protection is healthy");

const totpRecoveryMarkup = renderToStaticMarkup(createElement(ApprovalProofModal, {
  title: "Repair extension controls",
  detail: "Authenticate this repair on your device.",
  confirmLabel: "Repair controls",
  approvalGate: {
    enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false,
    cooldown_expires_at: null, locked_until: null, fail_closed: true,
    strict_all_decisions: false, totp_enabled: true,
  },
  error: "That authenticator code was not accepted.",
  onCancel: () => undefined,
  onConfirm: () => undefined,
}));
assert.match(totpRecoveryMarkup, /Authenticator code/);
assert.doesNotMatch(totpRecoveryMarkup, /Approval password/);
assert.match(totpRecoveryMarkup, /That authenticator code was not accepted/);
assert.match(totpRecoveryMarkup, /role="alert"/);
assert.match(totpRecoveryMarkup, /<form/);
assert.match(totpRecoveryMarkup, /id="[^"]*-approval-proof-totp"/);
assert.match(totpRecoveryMarkup, /for="[^"]*-approval-proof-totp"/);
assert.match(totpRecoveryMarkup, /type="submit"/);
assert.match(totpRecoveryMarkup, /autoComplete="one-time-code"/);
assert.match(totpRecoveryMarkup, /enterKeyHint="done"/);

const busyMarkup = renderToStaticMarkup(createElement(ApprovalProofModal, {
  title: "Repair extension controls",
  detail: "Authenticate this repair on your device.",
  confirmLabel: "Repair controls",
  busy: true,
  busyLabel: "Repairing…",
  approvalGate: {
    enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false,
    cooldown_expires_at: null, locked_until: null, fail_closed: true,
    strict_all_decisions: false, totp_enabled: true,
  },
  onCancel: () => undefined,
  onConfirm: () => undefined,
}));
assert.match(busyMarkup, /role="status"/);
assert.match(busyMarkup, /tabindex="0"/);
assert.match(busyMarkup, /Repairing…/);

const resolvedTotpGate = await fetchResolvedApprovalGate(async () => ({
  settings: { approval_gate: {
    enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false,
    cooldown_expires_at: null, locked_until: null, fail_closed: true,
    strict_all_decisions: false, totp_enabled: true,
  } },
}));
assert.equal(resolvedTotpGate?.totp_enabled, true);
await assert.rejects(fetchResolvedApprovalGate(async () => { throw new Error("settings unavailable"); }, { failClosed: true }), /settings unavailable/);

const mutationState = {
  kind: "ready" as const,
  catalog: { schema_version: "1.0.0", catalog_digest: "a".repeat(64), extensions: [] },
  effective: {
    schema_version: "1.0.0", health: "protected" as const, revision: 8,
    catalog_digest: "a".repeat(64), global_lockdown: false, controls: [], failures: [],
    layers: [{
      schema_version: "1.0.0", kind: "local-admin" as const, catalog_digest: "a".repeat(64),
      global_lockdown: false,
      controls: [{ target_kind: "extension" as const, target_id: "command.existing", state: "disabled" as const }],
    }],
  },
};
const targeted = buildExtensionMutation(mutationState, {
  extension: { extension_id: "command.new-extension", name: "New extension" }, enabled: false,
});
assert.equal(targeted.previous_revision, 8);
assert.deepEqual(targeted.layers[0]?.controls.map((control) => control.target_id), ["command.existing", "command.new-extension"]);
assert.equal(mutationState.effective.layers[0]?.controls.length, 1, "builder must not mutate loaded authority state");

const extension: ExtensionCatalogItem = {
  schema_version: 2, extension_id: "command.git", name: "Git", description: "Protects source-control commands.",
  enabled: true, required: false, trust_class: "first-party", activation: "default-on",
  publisher: { id: "hol", displayName: "HOL" }, icon: { kind: "none" },
  source: "built-in", version: "1.2.3", aliases: ["command.scm"],
  dependencies: [], conflicts: [], delegated_protection: null, ecosystem_ids: ["git"], executables: ["git"],
  project_markers: [".git"], reference_urls: [], action_classes: ["git.history.rewrite"],
  risk_classes: ["history-rewrite"], safer_alternatives: [], rule_count: 1,
  rules: [{
    rule_id: "command.git.hard-reset", rule_version: 1, title: "Hard reset",
    description: "Rewrites the worktree and index.", severity: "high", risk_classes: ["history-rewrite"],
    action_classes: ["git.history.rewrite"], safer_alternatives: [], default_mode: "review",
    matcher_kind: "ExecutableMatcher", safe_variants: [], compatibility_fallback: false,
  }],
  permission_count: 1,
  permissions: [{
    permission_id: "command.git.permission.hard-reset", schema_version: 1, extension_id: "command.git",
    implementation_version: "1.2.3", label: "Hard reset", description: "Controls destructive reset behavior.",
    risk_tier: "high", baseline_floor: "review", default_enabled: true, configurable: true, fixed_reason: null,
    typed_capabilities: [], action_classes: ["git.history.rewrite"], rule_ids: ["command.git.hard-reset"],
    dependencies: [], conflicts: [], implied_permissions: [], introduced_version: "1.0.0",
    deprecated: false, replacement_permission_id: null, safer_guidance: [], example_command: null, family: null,
  }],
};
const effective: EffectiveExtensionControls = {
  schema_version: "1.0.0", health: "protected", revision: 7, catalog_digest: "a".repeat(64),
  global_lockdown: false,
  controls: [{ target: { kind: "permission", target_id: "command.git.permission.hard-reset" }, state: "disabled" }],
  layers: [], failures: [],
};
const bulkPermissions = [
  extension.permissions[0]!,
  {
    ...extension.permissions[0]!,
    permission_id: "command.git.permission.managed-block",
    label: "Managed block",
  },
  {
    ...extension.permissions[0]!,
    permission_id: "command.git.permission.fixed",
    label: "Fixed safety rule",
    configurable: false,
  },
];
const bulkEffective: EffectiveExtensionControls = {
  ...effective,
  layers: [{
    schema_version: "1.0.0",
    kind: "signed-cloud",
    catalog_digest: effective.catalog_digest,
    global_lockdown: false,
    controls: [{
      target_kind: "permission",
      target_id: "command.git.permission.managed-block",
      state: "disabled",
    }],
  }],
};
assert.deepEqual(
  quickApplyPermissionIds(bulkPermissions, bulkEffective, "allow"),
  ["command.git.permission.hard-reset"],
  "bulk allow skips fixed permissions and organization-enforced blocks",
);
assert.deepEqual(
  quickApplyPermissionIds(bulkPermissions, bulkEffective, "block"),
  ["command.git.permission.hard-reset", "command.git.permission.managed-block"],
  "bulk deny can add a stricter local block to every configurable match",
);
assert.deepEqual(
  quickApplyPermissionIds(bulkPermissions, bulkEffective, "inherit"),
  ["command.git.permission.hard-reset", "command.git.permission.managed-block"],
  "recommended clears only configurable local overrides",
);
// A non-protected state must be explained right in the search console, not
// leave silently disabled controls.
const lockedSearchMarkup = renderToStaticMarkup(createElement(PatternSearchConsole, {
  catalog: [extension],
  readModel: catalogReadModelFromCatalog({ schema_version: "1.0.0", catalog_digest: "a".repeat(64), extensions: [extension] }),
  effective: { ...effective, health: "recovery-required", failures: [{ code: "fixture-state" }] },
  query: "git",
  onRefresh: () => undefined,
  onOpenExtension: () => undefined,
}));
assert.match(lockedSearchMarkup, /role="alert"/);
assert.match(lockedSearchMarkup, /Settings cannot be changed until Guard verifies local settings integrity\./);
assert.match(lockedSearchMarkup, /aria-pressed="false"[^>]*disabled/, "locked quick-apply controls stay disabled while they explain why");
const healthySearchMarkup = renderToStaticMarkup(createElement(PatternSearchConsole, {
  catalog: [extension],
  readModel: catalogReadModelFromCatalog({ schema_version: "1.0.0", catalog_digest: "a".repeat(64), extensions: [extension] }),
  effective,
  query: "git",
  onRefresh: () => undefined,
  onOpenExtension: () => undefined,
}));
assert.doesNotMatch(healthySearchMarkup, /Settings cannot be changed until Guard verifies local settings integrity/);
const totpChangeMarkup = renderToStaticMarkup(createElement(ReviewModal, {
  change: { extension, enabled: true }, busy: false, error: null,
  approvalGate: { enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: true },
  onCancel: () => undefined, onConfirm: () => undefined,
}));
assert.match(totpChangeMarkup, /Authenticator code/);
assert.doesNotMatch(totpChangeMarkup, /Approval password/);
const passwordChangeMarkup = renderToStaticMarkup(createElement(ReviewModal, {
  change: { extension, enabled: true }, busy: false, error: null,
  approvalGate: { enabled: true, configured: true, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null, locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false },
  onCancel: () => undefined, onConfirm: () => undefined,
}));
assert.match(passwordChangeMarkup, /Approval password/);
assert.doesNotMatch(passwordChangeMarkup, /Authenticator code/);

assert.equal(extensionDetailHref("command.git"), "/extensions/command.git");
assert.equal(extensionDetailHref("command.git", { ...DEFAULT_EXTENSION_DETAIL_URL_STATE, tab: "commands", ruleId: "command.git.hard-reset" }), "/extensions/command.git?tab=commands&rule=command.git.hard-reset");
assert.doesNotMatch(extensionDetailHref("command.git"), /#|guard-token/);
assert.equal(extensionEffectiveState(effective, extension), "enabled");
assert.equal(permissionEffectiveState(effective, extension, extension.permissions[0]!), "disabled");
assert.equal(extensionEffectiveState({ ...effective, global_lockdown: true }, { ...extension, required: true }), "disabled");
assert.equal(extensionEffectiveState({ ...effective, health: "tampered" }, extension), "disabled");
const noodle = {
  ...extension,
  extension_id: "command.noodle",
  name: "Noodle",
  enabled: false,
  trust_class: "external" as const,
  activation: "opt-in" as const,
};
assert.equal(extensionEffectiveState(effective, noodle), "disabled");
assert.equal(extensionEffectiveState({
  ...effective,
  layers: [{
    schema_version: "1.0.0",
    kind: "local-admin",
    catalog_digest: effective.catalog_digest,
    global_lockdown: false,
    controls: [{ target_kind: "extension", target_id: "command.noodle", state: "enabled" }],
  }],
  projection: {
    schema_version: "guard.daemon.extension-control-projection.v1",
    revision: 7,
    catalog_digest: effective.catalog_digest,
    health: "protected",
    extensions: [{
      extension_id: "command.noodle",
      effective_state: "allowed",
      local_state: "enabled",
      managed_state: "inherited",
      required: false,
      reason_codes: [],
    }],
    permissions: [],
  },
}, noodle), "enabled");

assert.equal(extensionPolicyRadioTabStop([
  { value: "inherit" },
  { value: "allow", disabled: true },
  { value: "block" },
], "allow", false), 0, "managed-disabled selected choice must leave an enabled radio tabbable");
assert.equal(extensionPolicyRadioTabStop([{ value: "inherit" }, { value: "block" }], "block", false), 1);
assert.equal(extensionPolicyRadioTabStop([{ value: "inherit" }], "inherit", true), -1);
const radioChoices = [{ disabled: false }, { disabled: true }, { disabled: false }];
assert.equal(nextExtensionPolicyRadioIndex(radioChoices, 0, "ArrowRight", false), 2, "arrows skip disabled choices");
assert.equal(nextExtensionPolicyRadioIndex(radioChoices, 2, "ArrowRight", false), 0, "arrows wrap");
assert.equal(nextExtensionPolicyRadioIndex(radioChoices, 0, "ArrowLeft", false), 2, "reverse arrows wrap");
assert.equal(nextExtensionPolicyRadioIndex(radioChoices, 0, "Enter", false), -1);
assert.equal(nextExtensionPolicyRadioIndex(radioChoices, 0, "ArrowRight", true), -1);
assert.equal(isCurrentExtensionPolicyDraft(4, 4), true);
assert.equal(isCurrentExtensionPolicyDraft(4, 5), false, "stale async completions must not update the active draft");

const policyDetailSource = readFileSync(new URL("./extension-control-center-detail.tsx", import.meta.url), "utf8");
const policyPanelSource = readFileSync(new URL("./extension-policy-panel.tsx", import.meta.url), "utf8");
const policyDraftSource = readFileSync(new URL("./use-extension-policy-draft.ts", import.meta.url), "utf8");
const workspaceHostSource = readFileSync(new URL("./protection-center/protection-center-workspace.tsx", import.meta.url), "utf8");
const patternSearchSource = readFileSync(new URL("./protection-center/components/pattern-search-console.tsx", import.meta.url), "utf8");
const quickApplyToolbarSource = readFileSync(new URL("./protection-center/components/quick-apply-toolbar.tsx", import.meta.url), "utf8");
const policyEditingLocksSource = readFileSync(new URL("./protection-center/components/policy-editing-locks.tsx", import.meta.url), "utf8");
const extensionNavigationSource = readFileSync(new URL("./protection-center/extension-navigation.ts", import.meta.url), "utf8");
assert.match(workspaceHostSource, /data-testid="extensions-workspace"/);
// A daemon that cannot prepare its verified catalog still serves the legacy
// catalog from the registry it holds in memory, so the page says what is
// reduced beside the list instead of replacing the page with an error.
assert.match(workspaceHostSource, /data-testid="catalog-preparation-degraded"/);
assert.match(
  workspaceHostSource,
  /role="status"[\s\S]{0,200}data-testid="catalog-preparation-degraded"/,
  "the degraded catalog notice is a status, not an alert that takes the page away",
);
assert.match(workspaceHostSource, /CATALOG_PREPARATION_DEGRADED_MESSAGE/);
assert.match(
  workspaceHostSource,
  /const catalog = reusableCatalogModel\(previous, fresh\);/,
  "model reuse compares the degraded mode too, so the notice cannot outlive the failure",
);
assert.match(
  workspaceHostSource,
  /const catalogDegraded = state\.kind === "ready" && state\.catalog\.degraded === CATALOG_PREPARATION_FAILED;/,
  "the notice is derived from a ready state, so it can never stand in for the list",
);
assert.match(workspaceHostSource, /pushExtensionHistory/);
assert.match(workspaceHostSource, /replaceExtensionHistory/);
assert.match(extensionNavigationSource, /guardAwareHref/);
assert.match(extensionNavigationSource, /export function pushExtensionHistory/);
assert.match(extensionNavigationSource, /export function replaceExtensionHistory/);
assert.match(policyDetailSource, /id="extension-policy-tabpanel"[\s\S]*role="tabpanel"[\s\S]*aria-labelledby="extension-tab-policy"/);
assert.match(policyDraftSource, /isCurrentExtensionPolicyDraft\(generation, draftGeneration\.current\)\) handleApiError/);
assert.match(
  policyDraftSource,
  /phase === "apply"[\s\S]*protectionChangeErrorMessage\(caught, command, shell\)/,
  "only apply, which may have committed, uses the uncertain-outcome wording",
);
assert.match(policyDraftSource, /knownProtectionChangeMessage\(caught, command, shell\)/);
assert.match(policyDraftSource, /authorityRecoverySentence\(caught, command, shell\)/);
assert.match(policyDraftSource, /const terminalCommands = props\.effective\.terminal_commands;/);
assert.doesNotMatch(policyDraftSource, /setError\(caught instanceof Error \? caught\.message/);
assert.match(policyDraftSource, /isCurrentExtensionPolicyDraft\(generation, draftGeneration\.current\)[\s\S]*Guard could not rebase this draft/);
assert.match(
  policyDraftSource,
  /props\.effective\.revision, props\.effective\.catalog_digest, props\.effective\.health, props\.effective\.global_lockdown/,
  "the draft re-seeds on integrity-health and lockdown transitions, not only revision or digest changes",
);
assert.match(policyPanelSource, /ArrowLeft[\s\S]*ArrowRight[\s\S]*ArrowUp[\s\S]*ArrowDown/);
assert.match(policyPanelSource, /PolicyEditingLocks/);
assert.match(
  policyEditingLocksSource,
  /Settings applied\. Editing stays locked/,
  "the shared lock notices carry the post-apply reload copy",
);
assert.match(patternSearchSource, /QuickApplyToolbar/);
assert.match(patternSearchSource, /PolicyEditingLocks/);
assert.match(quickApplyToolbarSource, /Quick apply to/);
assert.match(quickApplyToolbarSource, /Recommended/);
assert.match(quickApplyToolbarSource, /Allow all/);
assert.match(quickApplyToolbarSource, /Deny all/);
assert.match(quickApplyToolbarSource, /Changes stay in draft until you review and approve them/);

console.log("extensions-workspace.test.ts: all assertions passed");
