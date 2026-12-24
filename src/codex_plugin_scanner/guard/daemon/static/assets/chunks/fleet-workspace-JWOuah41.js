import { aU as ProtectionRepairFlowError, aV as RECHECK_UNAVAILABLE_SIGNATURE, r as reactExports, aW as waitForAuthorizeUrl, aX as startOrRecoverCloudConnect, aY as safeCloudConnectUrl, aZ as openPackageFirewallAuthorizeFallback, a_ as waitForCloudConnection, j as jsxRuntimeExports, A as ActionButton, a$ as isUnsupportedPlatformCheck, n as harnessDisplayName, b0 as protectionReasonText, b1 as HiMiniExclamationCircle, b2 as hasRepairableProtectionGap, b3 as remainingProtectionRepairParts, b4 as protectionGapSignature, b5 as repairOutcomeIsStalled, b6 as nextProtectionRepairOutcome, b7 as fetchResolvedApprovalGate, b8 as activeFailedHarnesses, b9 as resetRepairOutcomeTracker, i as HiMiniArrowPath, ah as HiMiniCheckCircle, ba as HiMiniWrenchScrewdriver, a9 as HiMiniChevronDown, bb as ApprovalProofModal, bc as useFleetAppPosture, $ as SectionLabel, aM as EmptyState, bd as harnessRowTone, be as appModesNote, bf as harnessRowStatus, a5 as HiMiniChevronRight, bg as HiMiniEye, bh as HiMiniXCircle, q as isConnectableAppHarness, av as protectionHealthFor, au as useProtectionPresentationState, bi as GuardHero, bj as ProofStrip, bk as HiMiniClipboardDocumentCheck, bl as HiMiniClipboard } from "../guard-dashboard.js";
import { H as HarnessVersionLabel, u as useHarnessDetection, d as detectedHarnesses, v as visibleHarnessesFor, i as inactiveInstallNeedsRepair, r as resolveDetectedAppStatus, s as setupStatusFor, a as versionCompatibilityFor } from "./harness-version-label-C-0BBN1g.js";
import { C as ConnectGuardCloudButton } from "./connect-guard-cloud-button-C6Om_4-m.js";
import { b as SUPPORTED_APPS_BRIEF, d as defaultConnectHarness, A as APP_STATUS_LABELS } from "./app-catalog-QSejsdJy.js";
import { G as GuardRepairRequestError, r as runGuardRepair } from "./guard-repair-api-DojsYhby.js";
const SUPPORTED_APPS_COPY = SUPPORTED_APPS_BRIEF;
function resolveFleetHeroCopy(cloudState, activeInstallCount, protectionState, urls) {
  const hasApps = activeInstallCount > 0;
  if (hasApps && protectionState === "checking") {
    return {
      status: "checking",
      headline: "Checking app protection",
      subheadline: "Guard is confirming local protection. This takes a moment.",
      primaryCtaLabel: "Open Protect",
      primaryCtaHref: urls.fleet_url,
      primaryCtaStartsCloudConnect: false,
      secondaryCtaLabel: "Open Home",
      secondaryCtaHref: urls.dashboard_url,
      secondaryCtaStartsCloudConnect: false
    };
  }
  if (hasApps && protectionState !== "protected") {
    return {
      status: protectionState,
      headline: protectionState === "partial" ? "Apps are partially protected" : "App protection is degraded",
      subheadline: protectionState === "partial" ? "Core protection passes. Finish the remaining proofs below to reach full protection." : "Some protection checks failed or remain unproven. Guard repairs what it can, and the details are below.",
      primaryCtaLabel: "Restore full protection",
      primaryCtaHref: "#protection-recovery",
      primaryCtaStartsCloudConnect: false,
      // The hero CTAs are hidden while protection is degraded; the recovery
      // panel below owns the connect action for that state.
      secondaryCtaLabel: cloudState === "local_only" ? "Connect this machine" : "Open Cloud Devices",
      secondaryCtaHref: cloudState === "local_only" ? urls.connect_url : urls.fleet_url,
      secondaryCtaStartsCloudConnect: false
    };
  }
  if (cloudState === "local_only") {
    return {
      status: hasApps ? "clear" : "setup_gap",
      headline: hasApps ? "Your apps are covered" : "Connect an app to start",
      subheadline: hasApps ? "Guard is protecting your local AI apps." : SUPPORTED_APPS_COPY,
      primaryCtaLabel: "Connect this machine",
      primaryCtaHref: urls.connect_url,
      primaryCtaStartsCloudConnect: true,
      secondaryCtaLabel: "Open Home",
      secondaryCtaHref: urls.dashboard_url,
      secondaryCtaStartsCloudConnect: false
    };
  }
  if (cloudState === "paired_waiting") {
    return {
      status: hasApps ? "clear" : "setup_gap",
      headline: hasApps ? "Apps covered, first proof pending" : "Connect an app to start",
      subheadline: hasApps ? "Guard is running. First cloud proof is on its way." : SUPPORTED_APPS_COPY,
      primaryCtaLabel: "Open Cloud Devices",
      primaryCtaHref: urls.fleet_url,
      primaryCtaStartsCloudConnect: false,
      secondaryCtaLabel: "Open Home",
      secondaryCtaHref: urls.dashboard_url,
      secondaryCtaStartsCloudConnect: false
    };
  }
  return {
    status: hasApps ? "clear" : "setup_gap",
    headline: hasApps ? "Your apps are covered" : "Connect an app to start",
    subheadline: hasApps ? "Confirm that Guard is running and protecting your local AI apps." : SUPPORTED_APPS_COPY,
    primaryCtaLabel: "Open Cloud Devices",
    primaryCtaHref: urls.fleet_url,
    primaryCtaStartsCloudConnect: false,
    secondaryCtaLabel: "Open Home",
    secondaryCtaHref: urls.dashboard_url,
    secondaryCtaStartsCloudConnect: false
  };
}
const AUTOMATIC_REPAIR_DELAY_MS = 2e3;
const AUTOMATIC_REPAIR_INTERVAL_MS = 10 * 6e4;
const STORAGE_KEY = "hol-guard.automatic-repair";
const startedInThisPage = /* @__PURE__ */ new Map();
function browserStorage() {
  try {
    return typeof window === "undefined" ? null : window.localStorage;
  } catch {
    return null;
  }
}
function storedStarts(storage) {
  try {
    const parsed = JSON.parse(storage?.getItem(STORAGE_KEY) ?? "{}");
    if (typeof parsed !== "object" || parsed === null) return {};
    return Object.fromEntries(
      Object.entries(parsed).filter((entry) => typeof entry[1] === "number")
    );
  } catch {
    return {};
  }
}
function startedRecently(startedAt, now) {
  return startedAt !== void 0 && Math.abs(now - startedAt) < AUTOMATIC_REPAIR_INTERVAL_MS;
}
function automaticRepairDue(signature, now = Date.now(), storage = browserStorage()) {
  if (signature === "") return false;
  return !startedRecently(startedInThisPage.get(signature), now) && !startedRecently(storedStarts(storage)[signature], now);
}
function recordAutomaticRepair(signature, now = Date.now(), storage = browserStorage()) {
  startedInThisPage.set(signature, now);
  try {
    const recent = Object.entries(storedStarts(storage)).filter(([, startedAt]) => startedRecently(startedAt, now));
    storage?.setItem(STORAGE_KEY, JSON.stringify({ ...Object.fromEntries(recent), [signature]: now }));
  } catch {
  }
}
function repairProofRejected(error) {
  return error instanceof GuardRepairRequestError && error.status >= 400 && error.status < 500;
}
async function repairUntilSettled(input) {
  const runFullRepair = input.runFullRepair ?? ((credentials) => runGuardRepair({ credentials }));
  if (input.credentials !== void 0) {
    await runFullRepair(input.credentials);
    return input.repairProtection();
  }
  try {
    return await input.repairProtection();
  } catch (error) {
    const recheckFailed = error instanceof ProtectionRepairFlowError && error.signature === RECHECK_UNAVAILABLE_SIGNATURE;
    if (!input.mayRunFullRepair || recheckFailed) throw error;
    try {
      await runFullRepair();
    } catch {
      throw error;
    }
    return input.repairProtection();
  }
}
function cloudPolicyRecoveryHint(input) {
  const cloudFailed = input.cloudSyncState === "failed" || Boolean(input.cloudPolicySyncError);
  if (input.cloudState !== "local_only" && (!cloudFailed || !input.dashboardUrl)) return null;
  return {
    actionLabel: input.cloudState === "local_only" ? "Connect Guard Cloud" : "Open Guard Cloud",
    detail: "Local Guard remains active. Guard Cloud policy proof is separate from local repair and is not changed here.",
    href: input.cloudState === "local_only" ? input.connectUrl : input.dashboardUrl,
    startsOAuth: input.cloudState === "local_only",
    title: "Guard Cloud policy proof"
  };
}
function cloudConnectPendingMessage(hasAuthorizeUrl, opened) {
  if (opened) {
    return "Complete sign-in in the opened window. This page will update automatically.";
  }
  return "Your browser blocked the sign-in window. Open the secure sign-in link below.";
}
function cloudConnectButtonLabel(state, defaultLabel) {
  if (state?.status === "working") return "Starting sign-in…";
  if (state?.status === "success") return "Guard Cloud connected";
  return defaultLabel;
}
function CloudPolicyRecovery({ cloudPolicy }) {
  const [cloudConnectState, setCloudConnectState] = reactExports.useState(null);
  const cloudConnectControllerRef = reactExports.useRef(null);
  const hint = cloudPolicyRecoveryHint(cloudPolicy);
  const isActiveCloudConnect = reactExports.useCallback(
    (controller) => cloudConnectControllerRef.current === controller && !controller.signal.aborted,
    []
  );
  const handleCloudConnect = reactExports.useCallback(async () => {
    cloudConnectControllerRef.current?.abort();
    const controller = new AbortController();
    cloudConnectControllerRef.current = controller;
    setCloudConnectState({
      authorizeUrl: null,
      message: "Starting secure Guard Cloud sign-in…",
      status: "working"
    });
    try {
      const status = await waitForAuthorizeUrl(
        await startOrRecoverCloudConnect(controller.signal),
        controller.signal
      );
      if (!isActiveCloudConnect(controller)) return;
      if (!status.connect_required) {
        setCloudConnectState({
          authorizeUrl: null,
          message: "Guard Cloud is connected.",
          status: "success"
        });
        return;
      }
      const flow = status.connect_flow;
      const authorizeUrl = safeCloudConnectUrl(flow?.authorize_url);
      if (!flow || !authorizeUrl) {
        throw new Error(
          flow?.detail || "Guard could not generate a secure sign-in link. Try again."
        );
      }
      const opened = openPackageFirewallAuthorizeFallback(authorizeUrl, flow.browser_opened);
      if (!isActiveCloudConnect(controller)) return;
      setCloudConnectState({
        authorizeUrl,
        message: cloudConnectPendingMessage(true, opened),
        status: "pending"
      });
      const connectedStatus = await waitForCloudConnection(status, {
        signal: controller.signal
      });
      if (!isActiveCloudConnect(controller)) return;
      if (!connectedStatus.connect_required) {
        setCloudConnectState({
          authorizeUrl: null,
          message: "Guard Cloud is connected.",
          status: "success"
        });
        return;
      }
      const detail = connectedStatus.connect_flow?.detail;
      const nextAuthorizeUrl = safeCloudConnectUrl(connectedStatus.connect_flow?.authorize_url);
      setCloudConnectState({
        authorizeUrl: nextAuthorizeUrl ?? authorizeUrl,
        message: connectedStatus.connect_flow?.state === "failed" ? detail || "Guard Cloud sign-in could not finish. Try again." : "Automatic checking stopped before sign-in finished. Complete sign-in, then try again.",
        status: connectedStatus.connect_flow?.state === "failed" ? "error" : "pending"
      });
    } catch (error) {
      if (!isActiveCloudConnect(controller)) return;
      setCloudConnectState({
        authorizeUrl: null,
        message: error instanceof Error ? error.message : "Guard could not start sign-in. Try again.",
        status: "error"
      });
    }
  }, [isActiveCloudConnect]);
  const handleCloudConnectClick = reactExports.useCallback(() => {
    void handleCloudConnect();
  }, [handleCloudConnect]);
  reactExports.useEffect(() => {
    cloudConnectControllerRef.current?.abort();
    cloudConnectControllerRef.current = null;
    setCloudConnectState(null);
  }, [cloudPolicy.cloudState, cloudPolicy.connectUrl]);
  reactExports.useEffect(() => () => cloudConnectControllerRef.current?.abort(), []);
  if (hint === null) return null;
  const cloudConnectDisabled = ["working", "success"].includes(cloudConnectState?.status ?? "");
  const cloudConnectMessageClassName = cloudConnectState?.status === "error" ? "text-sm text-red-600" : "text-sm text-slate-600";
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-3 border-t border-slate-200 pt-3 text-sm text-slate-600", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-medium text-brand-dark", children: hint.title }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1", children: hint.detail }),
    hint.startsOAuth ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-2 flex flex-wrap items-center gap-3", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(
        ActionButton,
        {
          onClick: handleCloudConnectClick,
          disabled: cloudConnectDisabled,
          variant: "outline",
          children: cloudConnectButtonLabel(cloudConnectState, hint.actionLabel)
        }
      ),
      cloudConnectState?.authorizeUrl ? /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { href: cloudConnectState.authorizeUrl, variant: "quiet", children: "Open secure sign-in" }) : null,
      cloudConnectState ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: cloudConnectMessageClassName, role: "status", children: cloudConnectState.message }) : null
    ] }) : /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { href: hint.href, variant: "outline", className: "mt-2", children: hint.actionLabel })
  ] });
}
function recoverySummary(failCount, unknownCount, needsConnectedApp, failedLabels = [], unsupportedCount = 0) {
  const unsupportedNote = unsupportedCount > 0 ? " Containment remains unavailable on this platform, so full protection cannot be reached here." : "";
  const protectionScope = unsupportedCount > 0 ? "supported" : "local";
  if (needsConnectedApp) {
    return `Connect an AI app to start local protection. Repair cannot finish until at least one app is connected.${unsupportedNote}`;
  }
  if (failCount === 0) {
    return `Complete the remaining ${protectionScope} proof here. Guard repairs and rechecks every ${unsupportedCount > 0 ? "repairable" : "local"} protection layer in one pass.${unsupportedNote}`;
  }
  let remainingProofs = "";
  if (unknownCount > 0) {
    remainingProofs = `, then confirm the remaining ${unknownCount} proof${unknownCount === 1 ? "" : "s"}`;
  }
  const namedFail = failedLabels[0]?.trim() ?? "";
  if (failCount === 1 && namedFail) {
    return `Repair ${namedFail} here${remainingProofs}. Guard repairs and rechecks every ${protectionScope} protection layer in one pass.${unsupportedNote}`;
  }
  const failedNoun = failCount === 1 ? "check" : "checks";
  return `Repair the ${failCount} failed ${failedNoun} here${remainingProofs}. Guard repairs and rechecks every ${protectionScope} protection layer in one pass.${unsupportedNote}`;
}
function repairButtonLabel(repairState, needsConnectedApp, hasUnsupportedGaps = false) {
  if (repairState?.status === "working") return "Repairing…";
  if (needsConnectedApp) return "Connect an app";
  if (repairState?.status === "error") return "Retry repair";
  return hasUnsupportedGaps ? "Repair supported protection" : "Repair protection";
}
const STALLED_REPAIR_SUMMARY = "Repair stopped after two attempts ended the same way.";
const STALLED_RECHECK_SUMMARY = "Repair stopped after two attempts could not recheck protection.";
const RUNTIME_STOP_COMMAND = "hol-guard daemon stop";
const RUNTIME_START_COMMAND = "hol-guard bootstrap";
const INLINE_COMMAND_CLASS = "rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[11px]";
const PROTECTION_CHECK_ACTIONS = {
  harness_hooks: {
    label: "App hooks",
    detail: "One or more app hooks need setup or repair."
  },
  daemon: {
    label: "Local runtime",
    detail: "The local Guard runtime needs attention before protection can finish."
  },
  policy_engine: {
    label: "Local policy engine",
    detail: "Guard could not confirm the local policy engine is ready."
  },
  rule_packs: {
    label: "Local rule packs",
    detail: "Guard cannot confirm the active local rule-pack proof yet."
  },
  decision_plane_compatibility: {
    label: "Decision plane",
    detail: "Guard reruns the decision-plane compatibility probe during repair. Retry here if it remains unproven."
  },
  containment_compatibility: {
    label: "Containment",
    detail: "Guard reruns the containment compatibility probe during repair. Retry here if it remains unproven."
  },
  sandbox: {
    label: "Sandbox",
    detail: "Guard reruns the sandbox enforcement probe during repair. Retry here if it remains unproven."
  },
  decision_stream: {
    label: "Command evidence",
    detail: "Guard attempts evidence-store recovery during repair. Run a protected command only if fresh proof is still needed."
  },
  tamper_checks: {
    label: "Local integrity checks",
    detail: "Managed Guard files or hooks did not pass integrity checks."
  }
};
function actionForCheck(check, repairHarness) {
  if (isUnsupportedPlatformCheck(check)) {
    return {
      label: "Unsupported on this platform",
      detail: "Containment controls are unavailable on this platform. Guard remains fail-closed; no repair is available."
    };
  }
  if (check.check_id === "harness_hooks" && repairHarness) {
    return {
      label: "App hooks",
      detail: `${harnessDisplayName(repairHarness)} hooks need setup or repair.`
    };
  }
  const action = PROTECTION_CHECK_ACTIONS[check.check_id];
  return action ? action : {
    label: check.check_id.replace(/_/g, " "),
    detail: "Guard could not confirm this protection proof."
  };
}
function ProtectionGapReason({ check }) {
  const reasonText = protectionReasonText(check.reason_code);
  if (reasonText === null) {
    return /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "mt-0.5 block font-mono text-[10px] text-slate-400", children: [
      "Reason code: ",
      check.reason_code
    ] });
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "mt-0.5 block text-slate-500", children: reasonText });
}
function ProtectionGapItem({
  action,
  check
}) {
  const unsupported = isUnsupportedPlatformCheck(check);
  let statusLabel = "Unproven";
  if (unsupported) {
    statusLabel = "Unsupported";
  } else if (check.status === "fail") {
    statusLabel = "Failed";
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsx("li", { className: "flex items-start gap-2 border-t border-brand-attention/10 py-3 first:border-t-0", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start gap-2 text-xs text-slate-600", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      HiMiniExclamationCircle,
      {
        className: `mt-0.5 h-3.5 w-3.5 shrink-0 ${check.status === "fail" ? "text-brand-attention" : "text-slate-400"}`,
        "aria-hidden": "true"
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-semibold text-brand-dark", children: action.label }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "ml-1 text-[10px] font-medium uppercase tracking-wide text-slate-400", children: statusLabel }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "mt-0.5 block", children: action.detail }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ProtectionGapReason, { check })
    ] })
  ] }) });
}
function StalledRepairPanel({
  tracker,
  repairableGaps,
  repairHarness
}) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-3 text-sm text-slate-600", "aria-live": "polite", role: "status", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-medium text-brand-dark", children: tracker?.signature === RECHECK_UNAVAILABLE_SIGNATURE ? STALLED_RECHECK_SUMMARY : STALLED_REPAIR_SUMMARY }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-1 list-disc space-y-0.5 pl-4", children: repairableGaps.map((check) => /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { children: [
      actionForCheck(check, repairHarness).label,
      " — ",
      protectionReasonText(check.reason_code) ?? /* @__PURE__ */ jsxRuntimeExports.jsxs("code", { className: "font-mono text-[11px]", children: [
        "Reason code: ",
        check.reason_code
      ] })
    ] }, check.check_id)) }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-2", children: [
      "Quit and reopen HOL Guard to restart the local runtime. Without the desktop app, run",
      " ",
      /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: INLINE_COMMAND_CLASS, children: RUNTIME_STOP_COMMAND }),
      ", then",
      " ",
      /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: INLINE_COMMAND_CLASS, children: RUNTIME_START_COMMAND }),
      "."
    ] })
  ] });
}
function HarnessSettingsLink({
  harness,
  onOpen
}) {
  const handleOpen = reactExports.useCallback(() => onOpen(harness), [harness, onOpen]);
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    "button",
    {
      type: "button",
      onClick: handleOpen,
      className: "min-h-8 text-sm font-medium text-brand-primary hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2",
      children: [
        "Open ",
        harnessDisplayName(harness),
        " settings"
      ]
    }
  );
}
function FleetProtectionRecovery(props) {
  const [repairState, setRepairState] = reactExports.useState(null);
  const [detailsOpen, setDetailsOpen] = reactExports.useState(false);
  const [repairOutcomeTracker, setRepairOutcomeTracker] = reactExports.useState(null);
  const [proofRequest, setProofRequest] = reactExports.useState(null);
  const gaps = props.health.checks.filter((check) => check.status !== "pass");
  const hasRepairableGaps = hasRepairableProtectionGap(gaps);
  const unsupportedGaps = gaps.filter(isUnsupportedPlatformCheck);
  const hasUnsupportedGaps = unsupportedGaps.length > 0;
  const unsupportedOnly = gaps.length > 0 && !hasRepairableGaps;
  const repairableGaps = gaps.filter((check) => !isUnsupportedPlatformCheck(check));
  const failCount = repairableGaps.filter((check) => check.status === "fail").length;
  const unknownCount = repairableGaps.length - failCount;
  const needsConnectedApp = remainingProtectionRepairParts(props.health).needsConnectedApp;
  const currentGapSignature = protectionGapSignature(props.health.checks);
  const repairStalled = repairOutcomeIsStalled(repairOutcomeTracker, currentGapSignature);
  const repairsAutomatically = failCount > 0 && !needsConnectedApp && !repairStalled;
  const [automaticSignature, setAutomaticSignature] = reactExports.useState(
    () => typeof window !== "undefined" && repairsAutomatically && automaticRepairDue(currentGapSignature) ? currentGapSignature : null
  );
  const runningRef = reactExports.useRef(false);
  const repairHarnessKey = props.repairHarnesses.join("\0");
  const repairHarnessList = reactExports.useMemo(
    () => repairHarnessKey ? repairHarnessKey.split("\0") : [],
    [repairHarnessKey]
  );
  const handleRepair = reactExports.useCallback(async (options) => {
    if (!hasRepairableGaps || runningRef.current) return;
    runningRef.current = true;
    setRepairState({
      status: "working",
      message: hasUnsupportedGaps ? "Repairing supported local protection. Containment remains unavailable on this platform…" : "Repairing app hooks, local runtime, local rule packs, and local integrity…"
    });
    try {
      const message = await repairUntilSettled({
        repairProtection: () => props.onRepairProtection(props.repairHarnesses),
        credentials: options.credentials,
        mayRunFullRepair: options.mayRunFullRepair
      });
      setRepairState({ status: "success", message });
      setRepairOutcomeTracker(null);
    } catch (error) {
      if (options.gate && options.credentials !== void 0 && repairProofRejected(error)) {
        setRepairState(null);
        setProofRequest({ gate: options.gate, error: error.message });
        return;
      }
      const message = error instanceof Error ? error.message : "Repair paused before every protection step completed. Retry to continue safely.";
      const outcomeSignature = error instanceof ProtectionRepairFlowError && error.signature ? error.signature : protectionGapSignature(props.health.checks);
      const outcomeHealthSignature = outcomeSignature === RECHECK_UNAVAILABLE_SIGNATURE ? protectionGapSignature(props.health.checks) : outcomeSignature;
      setRepairOutcomeTracker(
        (tracker) => nextProtectionRepairOutcome(tracker, outcomeSignature, outcomeHealthSignature)
      );
      setRepairState({
        status: "error",
        message,
        failedHarnesses: error instanceof ProtectionRepairFlowError ? error.failedHarnesses : void 0
      });
    } finally {
      runningRef.current = false;
    }
  }, [
    hasRepairableGaps,
    hasUnsupportedGaps,
    props.health.checks,
    props.onRepairProtection,
    props.repairHarnesses
  ]);
  const connectHarness = props.connectHarness ?? defaultConnectHarness(props.repairHarness, props.repairHarnesses);
  const startRepair = reactExports.useCallback(async () => {
    let gate = null;
    let gateKnown = true;
    try {
      gate = await fetchResolvedApprovalGate();
    } catch {
      gateKnown = false;
    }
    if (gate?.enabled) {
      setProofRequest({ gate, error: null });
      return;
    }
    await handleRepair({ mayRunFullRepair: gateKnown });
  }, [handleRepair]);
  const handleRepairClick = reactExports.useCallback(() => {
    if (needsConnectedApp && props.onRepairHarness) {
      props.onRepairHarness(connectHarness);
      return;
    }
    void startRepair();
  }, [connectHarness, needsConnectedApp, props.onRepairHarness, startRepair]);
  const handleProofConfirm = reactExports.useCallback((credentials) => {
    if (proofRequest === null) return;
    const { gate } = proofRequest;
    setProofRequest(null);
    void handleRepair({ credentials, gate, mayRunFullRepair: true });
  }, [handleRepair, proofRequest]);
  const handleProofCancel = reactExports.useCallback(() => setProofRequest(null), []);
  const handleRepairRef = reactExports.useRef(handleRepair);
  handleRepairRef.current = handleRepair;
  const idle = repairState === null && proofRequest === null;
  reactExports.useEffect(() => {
    if (!repairsAutomatically || !idle || !automaticRepairDue(currentGapSignature)) {
      setAutomaticSignature(null);
      return void 0;
    }
    setAutomaticSignature(currentGapSignature);
    let cancelled = false;
    let timer;
    void fetchResolvedApprovalGate().then((gate) => {
      if (cancelled) return;
      if (gate?.enabled) {
        setAutomaticSignature(null);
        return;
      }
      timer = setTimeout(() => {
        recordAutomaticRepair(currentGapSignature);
        setAutomaticSignature(null);
        void handleRepairRef.current({ mayRunFullRepair: true });
      }, AUTOMATIC_REPAIR_DELAY_MS);
    }).catch(() => {
      if (!cancelled) setAutomaticSignature(null);
    });
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [currentGapSignature, idle, repairsAutomatically]);
  const handleDetailsToggle = reactExports.useCallback(() => {
    setDetailsOpen((open) => !open);
  }, []);
  reactExports.useEffect(() => {
    setRepairState((state) => {
      if (state?.status !== "error" || !state.failedHarnesses) return state;
      const activeFailures = activeFailedHarnesses(state.failedHarnesses, repairHarnessList);
      if (activeFailures.length === state.failedHarnesses.length) return state;
      return { ...state, failedHarnesses: activeFailures };
    });
  }, [repairHarnessList]);
  reactExports.useEffect(() => {
    setRepairOutcomeTracker((tracker) => resetRepairOutcomeTracker(tracker, currentGapSignature));
  }, [currentGapSignature]);
  if (gaps.length === 0) return null;
  const working = repairState?.status === "working" || automaticSignature === currentGapSignature;
  const failedHarnesses = repairState?.status === "error" ? repairState.failedHarnesses ?? [] : [];
  const onRepairHarness = props.onRepairHarness;
  let recoveryHeading = "Restore local protection";
  if (unsupportedOnly) {
    recoveryHeading = "Containment unavailable on this platform";
  } else if (hasUnsupportedGaps) {
    recoveryHeading = "Repair supported protection";
  }
  if (working) recoveryHeading = "Guard is repairing itself";
  let summary = recoverySummary(
    failCount,
    unknownCount,
    needsConnectedApp,
    repairableGaps.filter((check) => check.status === "fail").map((check) => actionForCheck(check, props.repairHarness).label),
    unsupportedGaps.length
  );
  if (unsupportedOnly) {
    summary = "Containment controls are unavailable on this platform. Guard remains fail-closed; no repair is available.";
  } else if (working) {
    summary = "You don't need to do anything. Guard repairs and rechecks every local protection layer.";
  } else if (repairState && !repairStalled) {
    summary = repairState.message;
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    "section",
    {
      id: "protection-recovery",
      className: "border-y border-brand-attention/20 bg-brand-attention/[0.04] px-4 py-4 sm:px-5",
      children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0", "aria-live": "polite", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-2", children: [
              working ? /* @__PURE__ */ jsxRuntimeExports.jsx(
                HiMiniArrowPath,
                {
                  className: "h-4 w-4 shrink-0 animate-spin text-brand-blue motion-reduce:animate-none",
                  "aria-hidden": "true"
                }
              ) : repairState?.status === "success" ? /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCheckCircle, { className: "h-4 w-4 shrink-0 text-emerald-500", "aria-hidden": "true" }) : /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniWrenchScrewdriver, { className: "h-4 w-4 shrink-0 text-brand-attention", "aria-hidden": "true" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "text-sm font-semibold text-brand-dark", children: recoveryHeading })
            ] }),
            repairStalled && !working ? null : /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 max-w-3xl text-sm text-slate-600", children: summary })
          ] }),
          hasRepairableGaps && !repairStalled && !working ? /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { onClick: handleRepairClick, children: repairButtonLabel(repairState, needsConnectedApp, hasUnsupportedGaps) }) : null
        ] }),
        repairStalled && !working ? /* @__PURE__ */ jsxRuntimeExports.jsx(
          StalledRepairPanel,
          {
            tracker: repairOutcomeTracker,
            repairableGaps,
            repairHarness: props.repairHarness
          }
        ) : null,
        /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "button",
          {
            type: "button",
            onClick: handleDetailsToggle,
            "aria-expanded": detailsOpen,
            className: "mt-3 inline-flex items-center gap-1 text-xs font-medium text-brand-primary hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2",
            children: [
              hasRepairableGaps ? "View repair details" : "View protection details",
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                HiMiniChevronDown,
                {
                  className: `h-4 w-4 transition-transform ${detailsOpen ? "rotate-180" : ""}`,
                  "aria-hidden": "true"
                }
              )
            ]
          }
        ),
        detailsOpen ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-2", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "border-t border-brand-attention/10", children: gaps.map((check) => /* @__PURE__ */ jsxRuntimeExports.jsx(
            ProtectionGapItem,
            {
              action: actionForCheck(check, props.repairHarness),
              check
            },
            check.check_id
          )) }),
          onRepairHarness && !working && failedHarnesses.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex flex-wrap gap-x-4 gap-y-1 pb-3", children: failedHarnesses.map((harness) => /* @__PURE__ */ jsxRuntimeExports.jsx(HarnessSettingsLink, { harness, onOpen: onRepairHarness }, harness)) }) : null,
          /* @__PURE__ */ jsxRuntimeExports.jsx(CloudPolicyRecovery, { cloudPolicy: props.cloudPolicy })
        ] }) : null,
        proofRequest ? /* @__PURE__ */ jsxRuntimeExports.jsx(
          ApprovalProofModal,
          {
            title: "Repair Guard",
            detail: "Enter local approval proof before Guard repairs its daemon, hooks, and stale local state.",
            confirmLabel: "Repair Guard",
            approvalGate: proofRequest.gate,
            error: proofRequest.error,
            onCancel: handleProofCancel,
            onConfirm: handleProofConfirm
          }
        ) : null
      ]
    }
  );
}
function formatCount$1(value) {
  return value.toLocaleString();
}
function toInstallStatus(status) {
  if (status === "protected") return "active";
  if (status === "partial") return "partial";
  if (status === "needs_repair") return "partial";
  if (status === "found_unprotected") return "observed";
  return "not_installed";
}
function StatusIcon({ status, watching }) {
  if (watching) return /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniEye, { className: "h-4 w-4 shrink-0 text-brand-attention", "aria-hidden": "true" });
  if (status === "protected") return /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCheckCircle, { className: "h-4 w-4 shrink-0 text-emerald-500", "aria-hidden": "true" });
  if (status === "found_unprotected") return /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniEye, { className: "h-4 w-4 shrink-0 text-slate-400", "aria-hidden": "true" });
  if (status === "needs_repair") return /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniWrenchScrewdriver, { className: "h-4 w-4 shrink-0 text-brand-purple", "aria-hidden": "true" });
  if (status === "not_found") return /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniXCircle, { className: "h-4 w-4 shrink-0 text-slate-300", "aria-hidden": "true" });
  return /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniExclamationCircle, { className: "h-4 w-4 shrink-0 text-brand-attention", "aria-hidden": "true" });
}
function StatusBadge({ status }) {
  if (status === "partial") return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs font-medium text-brand-blue", children: "Partially protected" });
  if (status === "needs_repair") {
    return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs font-medium text-brand-attention", children: "Needs repair" });
  }
  const installStatus = toInstallStatus(status);
  const label = APP_STATUS_LABELS[installStatus];
  if (installStatus === "active") return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs font-medium text-emerald-600", children: label });
  if (installStatus === "partial") return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs font-medium text-brand-purple", children: label });
  if (installStatus === "observed") return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs font-medium text-slate-500", children: label });
  return /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs text-slate-400", children: label });
}
function AppSummary({ app, postureNote, watching, showBadge, onOpenAppDetail }) {
  const handleClick = reactExports.useCallback(() => onOpenAppDetail?.(app.harness), [onOpenAppDetail, app.harness]);
  const content = /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "flex min-w-0 items-center gap-3", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(StatusIcon, { status: app.status, watching }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "min-w-0", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "block truncate text-sm font-medium text-brand-dark", children: harnessDisplayName(app.harness) }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "block text-xs text-slate-400", children: [
          formatCount$1(app.inventoryCount),
          " actions · ",
          formatCount$1(app.policyCount),
          " decisions"
        ] }),
        postureNote !== null ? /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: `block text-xs ${watching ? "font-medium text-brand-attention" : "text-slate-400"}`, children: postureNote }) : null,
        /* @__PURE__ */ jsxRuntimeExports.jsx(HarnessVersionLabel, { compatibility: app.versionCompatibility })
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "flex shrink-0 items-center gap-2", children: [
      showBadge ? /* @__PURE__ */ jsxRuntimeExports.jsx(StatusBadge, { status: app.status }) : null,
      onOpenAppDetail ? /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniChevronRight, { className: "h-4 w-4 text-slate-300", "aria-hidden": "true" }) : null
    ] })
  ] });
  const layout = "flex min-w-0 flex-1 items-center justify-between gap-3 rounded-lg text-left";
  if (!onOpenAppDetail) return /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: layout, children: content });
  return /* @__PURE__ */ jsxRuntimeExports.jsx(
    "button",
    {
      type: "button",
      onClick: handleClick,
      className: `${layout} -mx-2 px-2 py-1 transition-colors hover:bg-slate-50/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue`,
      children: content
    }
  );
}
function rowNote(row, settings, harness, watching) {
  if (row === void 0) return null;
  const note = settings === null ? null : appModesNote(settings, harness);
  if (note !== null) return note;
  if (watching || row.hasOverride) return harnessRowStatus(row);
  return null;
}
function FleetAppCoverage(props) {
  const posture = useFleetAppPosture({ apps: props.postureApps, onChanged: props.onPostureChanged });
  const isWatching = (harness) => {
    const row = posture.rowFor(harness);
    return row !== void 0 && harnessRowTone(row) === "watch";
  };
  const ordered = [...props.apps].sort((a, b) => Number(isWatching(b.harness)) - Number(isWatching(a.harness)));
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-label": "App coverage", "data-testid": "fleet-app-coverage", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mb-4 flex flex-wrap items-end justify-between gap-x-4 gap-y-1", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "App coverage" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-slate-500", children: "Guard checks each app's actions. CIGAR adds project context so agents read less and spend fewer tokens. Turn on either or both." })
      ] }),
      posture.summary
    ] }),
    ordered.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "divide-y divide-slate-100 border-t border-slate-100", children: ordered.map((app) => {
      const row = posture.rowFor(app.harness);
      const watching = isWatching(app.harness);
      const control = posture.control(app.harness);
      const postureNote = rowNote(row, posture.settings, app.harness, watching);
      return /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "li",
        {
          className: watching ? "-mx-2 rounded-lg bg-brand-attention/[0.05] px-2 py-3" : "py-3",
          "data-harness": app.harness,
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between sm:gap-4", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                AppSummary,
                {
                  app,
                  postureNote,
                  watching,
                  showBadge: control === null || app.status !== "protected",
                  onOpenAppDetail: props.onOpenAppDetail
                }
              ),
              control
            ] }),
            posture.watchConfirm(app.harness)
          ]
        },
        app.harness
      );
    }) }) : /* @__PURE__ */ jsxRuntimeExports.jsx(
      EmptyState,
      {
        title: "No watched apps yet",
        body: "Run HOL Guard once with Codex, Claude Code, OpenCode, Copilot, Cursor, Gemini, Hermes, or another supported app and this machine will show coverage here.",
        tone: "teach"
      }
    ),
    posture.footer,
    props.notes
  ] });
}
function collectHarnesses(snapshot) {
  const harnesses = /* @__PURE__ */ new Set();
  for (const item of snapshot.items) {
    if (isConnectableAppHarness(item.harness)) harnesses.add(item.harness);
  }
  for (const receipt of snapshot.latest_receipts) {
    if (isConnectableAppHarness(receipt.harness)) harnesses.add(receipt.harness);
  }
  return Array.from(harnesses).sort((a, b) => a.localeCompare(b));
}
function renderReceiptContext(receipt) {
  return `${harnessDisplayName(receipt.harness)} · ${receipt.policy_decision.replace(/-/g, " ")}`;
}
function formatCount(value) {
  return value.toLocaleString();
}
function repairHarnessesFor(installs, health, setupStatusOf = () => void 0) {
  return Array.from(new Set(
    installs.filter((install) => install.active !== true ? inactiveInstallNeedsRepair(install, setupStatusOf(install.harness)) : health.apps.find(
      (app) => app.harness === install.harness
    )?.checks.find((check) => check.check_id === "harness_hooks")?.status !== "pass").map((install) => install.harness)
  ));
}
function FleetWorkspace(props) {
  const harnessDetection = useHarnessDetection();
  const harnesses = collectHarnesses(props.runtime);
  const managedInstalls = (props.runtime.managed_installs ?? []).filter((i) => isConnectableAppHarness(i.harness));
  const activeInstalls = managedInstalls.filter((i) => i.active);
  const inventory = props.inventory.kind === "ready" ? props.inventory.items.filter((i) => isConnectableAppHarness(i.harness)) : [];
  const detected = detectedHarnesses(harnessDetection);
  const visibleHarnesses = visibleHarnessesFor({
    managed: managedInstalls.map((item) => item.harness),
    observed: harnesses,
    inventory: inventory.map((item) => item.harness),
    detected,
    policies: props.policies.map((item) => item.harness)
  });
  const watchedHarnesses = visibleHarnessesFor({
    managed: managedInstalls.map((item) => item.harness),
    observed: harnesses,
    inventory: inventory.map((item) => item.harness),
    detected,
    policies: []
  });
  const runtimeState = props.runtime.runtime_state;
  const protectionHealth = protectionHealthFor(props.runtime);
  const protectionState = useProtectionPresentationState(protectionHealth);
  const receiptHarnesses = new Set(props.runtime.latest_receipts.map((r) => r.harness).filter(isConnectableAppHarness));
  const setupStatusOf = (harness) => setupStatusFor(harnessDetection, harness);
  const repairHarness = managedInstalls.find(
    (install) => inactiveInstallNeedsRepair(install, setupStatusOf(install.harness))
  )?.harness ?? visibleHarnesses.find((harness) => protectionHealthFor(props.runtime, harness).checks.some(
    (check) => check.check_id === "harness_hooks" && check.status === "fail"
  )) ?? visibleHarnesses[0];
  const repairHarnesses = repairHarnessesFor(managedInstalls, protectionHealth, setupStatusOf);
  const postureApps = (() => {
    const activeSet = new Set(activeInstalls.map((install) => install.harness));
    const known = /* @__PURE__ */ new Set([...managedInstalls.map((install) => install.harness), ...visibleHarnesses]);
    return Array.from(known, (harness) => ({ harness, active: activeSet.has(harness) })).sort((a, b) => a.harness.localeCompare(b.harness));
  })();
  const coverageApps = visibleHarnesses.map((harness) => {
    const install = managedInstalls.find((i) => i.harness === harness);
    const presentInventory = inventory.filter((i) => i.harness === harness && i.present);
    const appProtection = protectionHealthFor(props.runtime, harness);
    const status = resolveDetectedAppStatus(install, appProtection, presentInventory.length > 0, receiptHarnesses.has(harness), detected.includes(harness), setupStatusFor(harnessDetection, harness));
    return {
      harness,
      status,
      inventoryCount: presentInventory.length,
      policyCount: props.policies.filter((p) => p.harness === harness).length,
      versionCompatibility: versionCompatibilityFor(harnessDetection, harness) ?? null
    };
  });
  const heroCopy = resolveFleetHeroCopy(
    props.runtime.cloud_state,
    activeInstalls.length,
    protectionState,
    {
      fleet_url: props.runtime.fleet_url,
      dashboard_url: props.runtime.dashboard_url,
      connect_url: props.runtime.connect_url
    }
  );
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-8", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      GuardHero,
      {
        status: heroCopy.status,
        headline: heroCopy.headline,
        subheadline: heroCopy.subheadline,
        cta: protectionHealth.state !== "protected" ? null : heroCopy.primaryCtaStartsCloudConnect ? /* @__PURE__ */ jsxRuntimeExports.jsx(ConnectGuardCloudButton, { label: heroCopy.primaryCtaLabel, variant: "primary" }) : /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { href: heroCopy.primaryCtaHref, children: heroCopy.primaryCtaLabel }),
        secondaryCta: protectionHealth.state !== "protected" ? null : heroCopy.secondaryCtaStartsCloudConnect ? /* @__PURE__ */ jsxRuntimeExports.jsx(ConnectGuardCloudButton, { label: heroCopy.secondaryCtaLabel, variant: "outline" }) : /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { href: heroCopy.secondaryCtaHref, variant: "outline", children: heroCopy.secondaryCtaLabel })
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      ProofStrip,
      {
        items: [
          { label: "Needs review", value: formatCount(props.runtime.pending_count), tone: props.runtime.pending_count > 0 ? "blue" : "slate" },
          { label: "History", value: formatCount(props.runtime.receipt_count), tone: "purple" },
          { label: "Watched apps", value: formatCount(watchedHarnesses.length), tone: protectionHealth.state === "protected" ? "green" : "slate" },
          { label: "Runtime", value: runtimeState ? "active" : "offline", tone: runtimeState ? "green" : "slate" }
        ]
      }
    ),
    protectionState !== "checking" && protectionHealth.state !== "protected" ? /* @__PURE__ */ jsxRuntimeExports.jsx(
      FleetProtectionRecovery,
      {
        cloudPolicy: {
          cloudState: props.runtime.cloud_state,
          cloudSyncState: props.runtime.cloud_sync_health.state,
          cloudPolicySyncError: props.runtime.cloud_policy_sync_error,
          connectUrl: props.runtime.connect_url,
          dashboardUrl: props.runtime.dashboard_url
        },
        health: protectionHealth,
        repairHarness,
        repairHarnesses,
        onRepairProtection: props.onRepairProtection,
        onRepairHarness: props.onRepairHarness ?? props.onConnectHarness
      }
    ) : null,
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      FleetAppCoverage,
      {
        apps: coverageApps,
        postureApps,
        onOpenAppDetail: props.onOpenAppDetail,
        onPostureChanged: props.onRuntimeRefresh,
        notes: /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
          props.inventory.kind === "error" ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-3 text-xs text-slate-500", children: props.inventory.message }) : null,
          harnessDetection.kind === "error" ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-3 text-xs text-slate-500", children: harnessDetection.message }) : null
        ] })
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mb-4", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "Recent choices" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-slate-500", children: "What Guard decided recently." })
      ] }),
      props.runtime.latest_receipts.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "grid border-t border-slate-100 sm:grid-cols-2 sm:gap-x-8", children: props.runtime.latest_receipts.slice(0, 6).map((receipt) => /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 border-b border-slate-100 py-2.5", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "truncate text-sm font-medium text-brand-dark", children: receipt.artifact_name ?? receipt.artifact_id }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs text-slate-400", children: renderReceiptContext(receipt) })
      ] }, receipt.receipt_id)) }) : /* @__PURE__ */ jsxRuntimeExports.jsx(
        EmptyState,
        {
          title: "No choices yet",
          body: "Allow or block an action once and HOL Guard will start building local history for this machine."
        }
      )
    ] }),
    activeInstalls.length === 0 && /* @__PURE__ */ jsxRuntimeExports.jsx(
      SetupGuide,
      {
        hasReceipts: props.runtime.latest_receipts.length > 0,
        hasInventory: inventory.length > 0
      }
    )
  ] });
}
function SetupGuide(props) {
  const steps = [
    {
      id: "install",
      label: "Install Guard hook",
      description: "Run `hol-guard install` in your project to set up the approval hook.",
      command: "hol-guard install",
      done: props.hasInventory
    },
    {
      id: "run",
      label: "Run your AI app",
      description: "Start Codex, Claude Code, or another supported app. Guard will intercept risky actions.",
      done: props.hasReceipts
    },
    {
      id: "verify",
      label: "Verify in dashboard",
      description: "Check this dashboard to review app health and see receipts appear in History.",
      done: props.hasReceipts && props.hasInventory
    }
  ];
  const completedCount = steps.filter((s) => s.done).length;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-2xl border border-brand-blue/15 bg-brand-blue/[0.03] p-5 sm:p-6", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center justify-between", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "Setup guide" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-slate-500", children: completedCount === steps.length ? "Guard is set up and running!" : `${completedCount} of ${steps.length} steps completed` })
      ] }),
      completedCount === steps.length && /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCheckCircle, { className: "h-6 w-6 text-brand-green", "aria-hidden": "true" })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "mt-4 space-y-3", children: steps.map((step, index) => /* @__PURE__ */ jsxRuntimeExports.jsx(
      SetupStep,
      {
        stepNumber: index + 1,
        label: step.label,
        description: step.description,
        command: step.command,
        done: step.done
      },
      step.id
    )) })
  ] });
}
function SetupStep(props) {
  const [copied, setCopied] = reactExports.useState(false);
  const handleCopy = reactExports.useCallback(() => {
    if (!props.command) return;
    void navigator.clipboard.writeText(props.command).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2e3);
    });
  }, [props.command]);
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: `flex items-start gap-3 rounded-xl border p-3 ${props.done ? "border-brand-green/20 bg-brand-green/[0.04]" : "border-slate-200 bg-white"}`, children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: `mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-xs font-bold ${props.done ? "bg-brand-green text-white" : "bg-slate-100 text-slate-500"}`, children: props.done ? /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCheckCircle, { className: "h-4 w-4", "aria-hidden": "true" }) : props.stepNumber }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 flex-1", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: `text-sm font-medium ${props.done ? "text-brand-green-text" : "text-brand-dark"}`, children: props.label }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs text-slate-500", children: props.description }),
      props.command && /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "button",
        {
          onClick: handleCopy,
          className: "mt-1.5 inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-xs font-mono text-brand-dark transition-colors hover:bg-slate-100",
          children: [
            copied ? /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniClipboardDocumentCheck, { className: "h-3 w-3 text-brand-green", "aria-hidden": "true" }) : /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniClipboard, { className: "h-3 w-3", "aria-hidden": "true" }),
            props.command
          ]
        }
      )
    ] })
  ] });
}
export {
  FleetWorkspace,
  repairHarnessesFor
};
