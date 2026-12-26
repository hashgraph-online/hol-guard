import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import type { EffectiveExtensionControls } from "../extension-controls-api";
import type { GuardApprovalGatePublicConfig } from "../guard-types";
import { ProtectionAuthorityNotice } from "./components/protection-authority-notice";

function gate(enabled: boolean, configured: boolean): GuardApprovalGatePublicConfig {
  return {
    enabled, configured, cooldown_seconds: 0, cooldown_active: false, cooldown_expires_at: null,
    locked_until: null, fail_closed: true, strict_all_decisions: false, totp_enabled: false,
  };
}

const baseEffective: EffectiveExtensionControls = {
  schema_version: "1.0.0", health: "recovery-required", revision: 4, catalog_digest: "a".repeat(64),
  global_lockdown: false, controls: [], failures: [], layers: [],
};
const repairMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: baseEffective,
  approvalGate: gate(true, true),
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
  approvalGate: gate(true, true),
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(failedRepairMarkup, /hol-guard command controls recover-authority/, "a failed repair adds the terminal way");
assert.match(failedRepairMarkup, /<details/, "the terminal way stays folded behind the button");
assert.equal((failedRepairMarkup.match(/<button/g) ?? []).length, 1, "the terminal way adds no second button, even when opened");
assert.match(repairMarkup, /bg-amber-50/, "repair states use the warning treatment");
assert.match(repairMarkup, /bg-brand-blue/, "the primary action uses the brand primary button");

const degradedAckMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "degraded-acknowledged" },
  approvalGate: gate(true, true),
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
  approvalGate: gate(true, true),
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
  approvalGate: gate(true, true),
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(windowsUnenrolledMarkup, /custom install.*command controls enroll/);
assert.match(windowsUnenrolledMarkup, /Run this in PowerShell/);
assert.doesNotMatch(windowsUnenrolledMarkup, /hol-guard command controls enroll/);

const approvalSetupMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "unenrolled" },
  approvalGate: gate(false, false),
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
  approvalGate: gate(false, true),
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
  approvalGate: gate(false, false),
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
  approvalGate: gate(false, true),
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(disabledGateRepairMarkup, /Set up approval/);
assert.doesNotMatch(disabledGateRepairMarkup, /Repair protection<\/button>/, "a disabled gate cannot supply the repair proof");

const unconfiguredAckMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "degraded-unacknowledged" },
  approvalGate: gate(false, false),
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(unconfiguredAckMarkup, /Set up approval/);
assert.doesNotMatch(unconfiguredAckMarkup, /Acknowledge limited state<\/button>/);

const unconfiguredAckedMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "degraded-acknowledged" },
  approvalGate: gate(false, false),
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.match(unconfiguredAckedMarkup, /Set up approval/);
assert.match(unconfiguredAckedMarkup, /recover-authority/);

const protectedMarkup = renderToStaticMarkup(createElement(ProtectionAuthorityNotice, {
  effective: { ...baseEffective, health: "protected" },
  approvalGate: gate(true, true),
  onAction: () => undefined,
  onCheckAgain: () => undefined,
  onOpenApprovalSettings: () => undefined,
}));
assert.equal(protectedMarkup, "", "no authority surface renders when protection is healthy");

console.log("protection-authority-notice.test.ts: all assertions passed");
