import {
  cloudPolicyRecoveryHint,
  hasRepairableProtectionGap,
  isUnsupportedPlatformCheck,
} from "./fleet-protection-recovery";
import { recoverySummary } from "./fleet-protection-recovery-copy";
import { defaultConnectHarness } from "./apps/app-catalog";
import { activeFailedHarnesses, ProtectionRepairFlowError } from "./protection-repair-flow";
import { repairHarnessesFor } from "./fleet-workspace";
import { resolveFleetHeroCopy } from "./fleet-hero-copy";
import {
  inactiveInstallNeedsRepair,
  isHarnessDetectedItems,
  resolveDetectedAppStatus,
  visibleHarnessesFor,
} from "./harness-detection";
import type { FleetHeroCopy } from "./fleet-hero-copy";
import type { GuardProtectionCheck } from "./guard-types";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(message);
  }
}

const unsupportedContainmentCheck: GuardProtectionCheck = {
  check_id: "containment_compatibility",
  status: "fail",
  reason_code: "unsupported_platform",
};
const ordinaryContainmentFailure: GuardProtectionCheck = {
  check_id: "containment_compatibility",
  status: "fail",
  reason_code: "containment_probe_failed",
};
assert(
  isUnsupportedPlatformCheck(unsupportedContainmentCheck),
  "unsupported containment is identified from its stable reason code",
);
assert(
  !hasRepairableProtectionGap([unsupportedContainmentCheck]),
  "unsupported-only protection gaps do not offer futile repair",
);
assert(
  hasRepairableProtectionGap([unsupportedContainmentCheck, ordinaryContainmentFailure]),
  "repair remains available when a supported protection gap also needs attention",
);

const targetedRepairError = new ProtectionRepairFlowError("App hooks need repair.", ["codex", "grok"]);
assert(
  targetedRepairError.failedHarnesses.length === 2,
  "repair failures retain every app needed for the next actions",
);
assert(
  defaultConnectHarness(undefined, []) === "codex",
  "empty fleet still opens a supported app from Connect an app",
);
assert(
  defaultConnectHarness(undefined, ["grok", "claude-code"]) === "grok",
  "observed apps keep their own connect target",
);
assert(
  defaultConnectHarness("grok", []) === "grok",
  "empty managed installs still connect the first visible fleet app",
);

const noProtectionHealth = {
  harness: "omp",
  state: "degraded" as const,
  label: "Not protected",
  detail: "No managed hooks.",
  evidence_gap: true,
  checks: [],
  reason_codes: [],
};
assert(
  resolveDetectedAppStatus(undefined, noProtectionHealth, false, false, true) === "found_unprotected",
  "detected OMP and ZCode installs appear as observed before Guard manages their hooks",
);
assert(
  resolveDetectedAppStatus(undefined, noProtectionHealth, false, false, false) === "not_found",
  "apps without detection or activity remain absent",
);
const detectedApps = visibleHarnessesFor({
  managed: ["codex"],
  observed: [],
  inventory: [],
  detected: ["omp", "zcode"],
  policies: [],
});
assert(
  detectedApps.join(",") === "codex,omp,zcode",
  "Protect includes locally detected OMP and ZCode without requiring prior activity",
);
const museCoverageApps = visibleHarnessesFor({
  managed: [],
  observed: [],
  inventory: ["muse"],
  detected: ["muse"],
  policies: [],
});
assert(
  museCoverageApps.join(",") === "muse",
  "App coverage includes Muse when the daemon detects it and inventory reports its artifacts",
);
const qoderCoverageApps = visibleHarnessesFor({
  managed: [],
  observed: [],
  inventory: ["qoder"],
  detected: ["qoder"],
  policies: [],
});
assert(
  qoderCoverageApps.join(",") === "qoder",
  "App coverage includes Qoder when the daemon detects it and inventory reports its artifacts",
);
assert(
  isHarnessDetectedItems([{ harness: "zcode", status: "found" }], "zcode"),
  "app detail preserves detection for config-only harnesses",
);
assert(
  activeFailedHarnesses(["codex", "codex", "grok"], ["grok"])[0] === "grok",
  "resolved and duplicate app failures do not leave stale repair actions",
);

const urls = {
  fleet_url: "https://hol.org/guard/protect",
  dashboard_url: "http://localhost:7392",
  connect_url: "http://localhost:7392/connect",
};

const localOnlyWithApps = resolveFleetHeroCopy("local_only", 2, "protected", urls);
assert(
  localOnlyWithApps.primaryCtaLabel !== "Open Cloud Devices",
  `F1: local_only primary CTA must not be "Open Cloud Devices" — got "${localOnlyWithApps.primaryCtaLabel}"`
);
assert(
  localOnlyWithApps.primaryCtaHref === urls.connect_url,
  `F1: local_only primary CTA href should be connect_url — got "${localOnlyWithApps.primaryCtaHref}"`
);
assert(
  localOnlyWithApps.primaryCtaStartsCloudConnect === true,
  "F1: local_only primary CTA must start the OAuth connect flow instead of a static link"
);
assert(
  localOnlyWithApps.primaryCtaLabel.toLowerCase().includes("connect"),
  `F1: local_only primary CTA label should mention connect — got "${localOnlyWithApps.primaryCtaLabel}"`
);
assert(localOnlyWithApps.status === "clear", "F1: local_only with apps status should be clear");

const localOnlyNoApps = resolveFleetHeroCopy("local_only", 0, "degraded", urls);
assert(
  localOnlyNoApps.primaryCtaHref === urls.connect_url,
  `F2: local_only no-apps primary CTA href should be connect_url — got "${localOnlyNoApps.primaryCtaHref}"`
);
assert(
  localOnlyNoApps.primaryCtaStartsCloudConnect === true,
  "F2: local_only no-apps primary CTA must start the OAuth connect flow"
);
assert(localOnlyNoApps.status === "setup_gap", "F2: local_only no apps status should be setup_gap");

const localOnlyDegraded = resolveFleetHeroCopy("local_only", 2, "degraded", urls);
assert(
  localOnlyDegraded.secondaryCtaStartsCloudConnect === false,
  "degraded hero CTAs stay hidden; the protection recovery panel owns the connect action"
);
assert(
  localOnlyDegraded.primaryCtaStartsCloudConnect === false,
  "degraded local_only primary CTA stays on local protection repair"
);

const pairedWaitingWithApps = resolveFleetHeroCopy("paired_waiting", 3, "protected", urls);
assert(
  pairedWaitingWithApps.primaryCtaLabel === "Open Cloud Devices",
  `F3: paired_waiting primary CTA should be "Open Cloud Devices" — got "${pairedWaitingWithApps.primaryCtaLabel}"`
);
assert(
  pairedWaitingWithApps.headline.toLowerCase().includes("proof") ||
    pairedWaitingWithApps.subheadline.toLowerCase().includes("proof"),
  "F3: paired_waiting copy should mention proof in headline or subheadline"
);
assert(pairedWaitingWithApps.status === "clear", "F3: paired_waiting with apps status should be clear");

const pairedWaitingNoApps = resolveFleetHeroCopy("paired_waiting", 0, "degraded", urls);
assert(pairedWaitingNoApps.status === "setup_gap", "F3b: paired_waiting no apps status should be setup_gap");

const pairedActiveWithApps = resolveFleetHeroCopy("paired_active", 2, "protected", urls);
assert(
  pairedActiveWithApps.primaryCtaLabel === "Open Cloud Devices",
  `F4: paired_active primary CTA should be "Open Cloud Devices" — got "${pairedActiveWithApps.primaryCtaLabel}"`
);
assert(
  pairedActiveWithApps.primaryCtaHref === urls.fleet_url,
  `F4: paired_active primary CTA href should be fleet_url — got "${pairedActiveWithApps.primaryCtaHref}"`
);
assert(pairedActiveWithApps.status === "clear", "F4: paired_active with apps status should be clear");

const pairedActiveNoApps = resolveFleetHeroCopy("paired_active", 0, "degraded", urls);

const localCloudProof = cloudPolicyRecoveryHint({
  cloudState: "local_only",
  cloudSyncState: "disabled",
  cloudPolicySyncError: null,
  connectUrl: urls.connect_url,
});
assert(localCloudProof?.actionLabel === "Connect Guard Cloud", "local Cloud proof uses the separate connect action");
assert(localCloudProof?.startsOAuth === true, "disconnected Cloud proof starts the local OAuth flow");
assert(
  localCloudProof?.detail.includes("Local Guard remains active") === true,
  "missing Cloud proof must not degrade local Guard copy",
);
assert(
  localCloudProof?.detail.includes("separate from local repair") === true,
  "Cloud proof must not be described as a local integrity repair",
);
const activeCloudProof = cloudPolicyRecoveryHint({
  cloudState: "paired_active",
  cloudSyncState: "healthy",
  cloudPolicySyncError: null,
  connectUrl: urls.connect_url,
});
assert(activeCloudProof === null, "healthy Cloud proof needs no recovery hint");
const pendingCloudProof = cloudPolicyRecoveryHint({
  cloudState: "paired_active",
  cloudSyncState: "pending",
  cloudPolicySyncError: null,
  connectUrl: urls.fleet_url,
});
assert(pendingCloudProof === null, "queued Cloud sync must not appear on local protection repair");
const staleCloudProof = cloudPolicyRecoveryHint({
  cloudState: "paired_active",
  cloudSyncState: "stale",
  cloudPolicySyncError: null,
  connectUrl: urls.fleet_url,
});
assert(staleCloudProof === null, "stale Cloud sync must not appear on local protection repair");
const failedCloudProof = cloudPolicyRecoveryHint({
  cloudState: "paired_active",
  cloudSyncState: "failed",
  cloudPolicySyncError: null,
  connectUrl: urls.connect_url,
  dashboardUrl: urls.dashboard_url,
});
assert(
  failedCloudProof?.actionLabel === "Open Guard Cloud" &&
    failedCloudProof.detail.includes("separate from local repair") &&
    failedCloudProof.startsOAuth === false &&
    failedCloudProof.href === urls.dashboard_url,
  "failed Cloud proof remains an independent Cloud action",
);
assert(
  failedCloudProof.href !== urls.connect_url,
  "already-connected Cloud recovery must not open the connect page",
);
const missingDashboardCloudProof = cloudPolicyRecoveryHint({
  cloudState: "paired_active",
  cloudSyncState: "failed",
  cloudPolicySyncError: null,
  connectUrl: urls.connect_url,
});
assert(missingDashboardCloudProof === null, "connected Cloud recovery requires a dashboard URL");
assert(
  recoverySummary(1, 0, false, ["App hooks"]) ===
    "Repair App hooks here. Guard repairs and rechecks every local protection layer in one pass.",
  "a single failed local check is named instead of a generic count",
);
const mixedProtectionSummary = recoverySummary(1, 0, false, ["App hooks"], 3);
assert(
  mixedProtectionSummary.includes("Containment remains unavailable on this platform") &&
    mixedProtectionSummary.includes("full protection cannot be reached here"),
  "mixed repair copy distinguishes supported repairs from permanently unsupported containment",
);

const degradedWithApps = resolveFleetHeroCopy("paired_active", 2, "degraded", urls);
assert(degradedWithApps.status === "degraded", "active installs cannot imply protected fleet health");
assert(degradedWithApps.headline === "App protection is degraded", "degraded fleet copy is explicit");
assert(pairedActiveNoApps.status === "setup_gap", "F5: paired_active no apps status should be setup_gap");

const checkingWithApps = resolveFleetHeroCopy("paired_active", 2, "checking", urls);
assert(checkingWithApps.status === "checking", "unproven fleet health must not look degraded");
assert(checkingWithApps.headline === "Checking app protection", "checking fleet copy is explicit");
assert(
  !checkingWithApps.headline.toLowerCase().includes("degraded"),
  "checking fleet copy must not use degraded language",
);

const targetedRepairs = repairHarnessesFor(
  [
    { harness: "codex", active: true },
    { harness: "grok", active: true },
    { harness: "cursor", active: false },
  ],
  {
    schema_version: "guard.protection-health.v1",
    state: "degraded",
    label: "Degraded",
    detail: "One app needs repair.",
    evidence_gap: false,
    checks: [],
    reason_codes: [],
    apps: [
      {
        harness: "codex",
        state: "protected",
        label: "Protected",
        detail: "Hooks verified.",
        evidence_gap: false,
        checks: [{ check_id: "harness_hooks", status: "pass", reason_code: "hooks_verified" }],
        reason_codes: ["hooks_verified"],
      },
      {
        harness: "grok",
        state: "degraded",
        label: "Degraded",
        detail: "Hooks need repair.",
        evidence_gap: false,
        checks: [{ check_id: "harness_hooks", status: "fail", reason_code: "hook_verification_failed" }],
        reason_codes: ["hook_verification_failed"],
      },
    ],
  },
);
assert(
  targetedRepairs.length === 2 && targetedRepairs[0] === "grok" && targetedRepairs[1] === "cursor",
  "F8: fleet repair must reinstall inactive apps and active apps with failed hook proof",
);

// Disconnecting an app leaves its install record inactive. Once the daemon reports the app's
// setup status, that status decides whether the inactive record still needs repair.
const emptyFleetHealth = {
  schema_version: "guard.protection-health.v1" as const,
  state: "protected" as const,
  label: "Protected",
  detail: "",
  evidence_gap: false,
  checks: [],
  reason_codes: [],
  apps: [],
};
const disconnectedInstalls = [
  { harness: "codex", active: false },
  { harness: "grok", active: false },
  { harness: "cursor", active: false },
];
const reportedStatus: Record<string, "found" | "not_found" | "needs_repair"> = {
  codex: "found",
  grok: "not_found",
  cursor: "needs_repair",
};
const disconnectedRepairs = repairHarnessesFor(
  disconnectedInstalls,
  emptyFleetHealth,
  (harness) => reportedStatus[harness],
);
assert(
  disconnectedRepairs.length === 1 && disconnectedRepairs[0] === "cursor",
  "fleet repair must not reinstall an app the user disconnected unless its setup check says it needs repair",
);
assert(
  repairHarnessesFor(disconnectedInstalls, emptyFleetHealth).length === 3,
  "without a reported setup status an inactive install record still counts as needing repair",
);
for (const status of ["found", "not_found"] as const) {
  assert(!inactiveInstallNeedsRepair({ active: false }, status), `a disconnected app reported ${status} needs no repair`);
}
for (const status of ["needs_repair", "protected", undefined] as const) {
  assert(inactiveInstallNeedsRepair({ active: false }, status), `an inactive record reported ${status} still needs repair`);
}
assert(
  resolveDetectedAppStatus({ active: false }, noProtectionHealth, false, false, true, "protected") === "needs_repair",
  "a stale protected status never makes a disconnected app look protected",
);
assert(!inactiveInstallNeedsRepair({ active: true }, undefined), "an active install is never repaired for being inactive");
assert(
  resolveDetectedAppStatus({ active: false }, noProtectionHealth, false, false, true, "found") === "found_unprotected",
  "a disconnected app the daemon reports as found shows as observed, not Needs repair",
);
assert(
  resolveDetectedAppStatus({ active: false }, noProtectionHealth, false, false, false, "not_found") === "not_found",
  "a disconnected app the daemon no longer finds is not listed as needing repair",
);
assert(
  resolveDetectedAppStatus({ active: false }, noProtectionHealth, false, false, true) === "needs_repair",
  "without a reported setup status an inactive install record still shows Needs repair",
);

const watchModeCodexHealth = {
  harness: "codex",
  state: "degraded" as const,
  label: "Degraded",
  detail: "Watch posture is observe-only.",
  evidence_gap: false,
  checks: [{ check_id: "harness_hooks", status: "pass" as const, reason_code: "hooks_verified" }],
  reason_codes: ["hooks_verified"],
};
assert(
  resolveDetectedAppStatus({ active: true }, watchModeCodexHealth, true, true, true) === "partial",
  "active Codex with passing hooks is not a repair loop when global protection is Watch",
);
assert(
  resolveDetectedAppStatus({ active: true }, watchModeCodexHealth, true, true, true, "needs_repair") === "needs_repair",
  "an active install whose latest setup check failed needs repair, matching Guard Cloud",
);
assert(
  resolveDetectedAppStatus(undefined, noProtectionHealth, false, false, true, "protected") === "protected",
  "an app with Guard hooks but no install record is protected, matching Guard Cloud",
);
const missingHookProofHealth = { ...watchModeCodexHealth, checks: [] };
assert(
  resolveDetectedAppStatus({ active: true }, missingHookProofHealth, true, true, true) === "needs_repair",
  "active installs without an app-specific hook proof still need repair",
);

const allStates: FleetHeroCopy[] = [localOnlyWithApps, pairedWaitingWithApps, pairedActiveWithApps];
for (const state of allStates) {
  assert(
    state.secondaryCtaLabel === "Open Home",
    `F6: secondary CTA should always be "Open Home" — got "${state.secondaryCtaLabel}"`
  );
  assert(
    state.secondaryCtaHref === urls.dashboard_url,
    `F6: secondary CTA href should be dashboard_url — got "${state.secondaryCtaHref}"`
  );
}

const JARGON = ["daemon", "runtime", "harness", "artifact", "MCP"];
function containsJargon(text: string): boolean {
  return JARGON.some((word) => text.toLowerCase().includes(word.toLowerCase()));
}

const allCopies = [
  localOnlyWithApps, localOnlyNoApps, localOnlyDegraded, pairedWaitingWithApps, pairedWaitingNoApps, pairedActiveWithApps, pairedActiveNoApps,
];
for (const copy of allCopies) {
  assert(
    !containsJargon(copy.headline),
    `F7: headline must not contain jargon — got: "${copy.headline}"`
  );
  assert(
    !containsJargon(copy.subheadline),
    `F7: subheadline must not contain jargon — got: "${copy.subheadline}"`
  );
  assert(
    !containsJargon(copy.primaryCtaLabel),
    `F7: primaryCtaLabel must not contain jargon — got: "${copy.primaryCtaLabel}"`
  );
  if (copy.primaryCtaStartsCloudConnect) {
    assert(
      copy.primaryCtaHref === urls.connect_url,
      `F7: OAuth-flagged primary CTA must keep href connect_url — got "${copy.primaryCtaHref}"`
    );
  }
  if (copy.secondaryCtaStartsCloudConnect) {
    assert(
      copy.secondaryCtaHref === urls.connect_url,
      `F7: OAuth-flagged secondary CTA must keep href connect_url — got "${copy.secondaryCtaHref}"`
    );
  }
}
assert(
  pairedActiveWithApps.primaryCtaStartsCloudConnect === false &&
    pairedActiveWithApps.secondaryCtaStartsCloudConnect === false,
  "connected fleet CTAs stay plain cloud links without an OAuth flow"
);

console.log("fleet-workspace.test.ts: all tests passed");
