import { r as reactExports, dg as createAnswerOrder, gO as withDeadline, dx as fetchEffectiveExtensionControls, bc as fetchResolvedApprovalGate, F as fetchSettings, f2 as recoverExtensionControlAuthority, j as jsxRuntimeExports, bh as ApprovalProofModal, di as ExtensionControlApiError } from "../guard-dashboard.js";
import { p as protectionCenterLoadError } from "./protection-copy-CHeruyEj.js";
import { P as PAGE_READ_LIMIT_MS, r as readUntilAnswered, d as ExtensionsLoadError } from "./protection-workspace-states-CrTbvLKD.js";
const PROTECTION_REPAIR_ROUTE = "/protection/repair";
const REPAIRABLE_HEALTH = /* @__PURE__ */ new Set(["tampered", "recovery-required"]);
function protectionRepairView(health, gateReady) {
  if (health === "protected") {
    return {
      title: "Trusted settings are protected",
      body: "Trusted settings pass their integrity check. Retry the blocked action. If it still fails, open Home to check Guard.",
      action: "home",
      actionLabel: "Back to Home"
    };
  }
  if (REPAIRABLE_HEALTH.has(health)) {
    if (!gateReady) {
      return {
        title: "Trusted protection needs repair",
        body: "Trusted protection settings need repair, and local approval is not set up yet. Set up approval, then return here and press Repair protection.",
        action: "setup",
        actionLabel: "Set up approval"
      };
    }
    return {
      title: "Trusted protection needs repair",
      body: "Trusted protection settings need repair before this action can run. Press Repair protection, approve it, then retry the blocked action.",
      action: "repair",
      actionLabel: "Repair protection"
    };
  }
  return {
    title: "Protection does not need this repair",
    body: "This page rebuilds trusted protection settings after they fail a check. Open Extensions to see the current state.",
    action: "extensions",
    actionLabel: "Open Extensions"
  };
}
function repairFailureMessage(error) {
  if (error instanceof ExtensionControlApiError) {
    if (error.code === "authority_not_recoverable") {
      return "These protection settings do not need this repair. Retry the blocked action.";
    }
    if (error.status === 423 || (error.code ?? "").includes("approval")) {
      return "Approval did not succeed. Check the password and authenticator code, then press Repair protection again.";
    }
  }
  return "Repair did not complete. Press Repair protection and try again.";
}
function ProtectionRepairPage(props) {
  const [page, setPage] = reactExports.useState({ kind: "loading" });
  const [proofOpen, setProofOpen] = reactExports.useState(false);
  const [busy, setBusy] = reactExports.useState(false);
  const [error, setError] = reactExports.useState(null);
  const answerOrderRef = reactExports.useRef(createAnswerOrder());
  const openReadsRef = reactExports.useRef(/* @__PURE__ */ new Set());
  const guardAway = props.guardAway === true;
  const [unconfirmed, setUnconfirmed] = reactExports.useState(guardAway);
  const awayRef = reactExports.useRef(guardAway);
  const outagesRef = reactExports.useRef(0);
  reactExports.useEffect(() => {
    awayRef.current = guardAway;
    if (!guardAway) return;
    outagesRef.current += 1;
    setUnconfirmed(true);
  }, [guardAway]);
  const proofOpenRef = reactExports.useRef(proofOpen);
  proofOpenRef.current = proofOpen;
  const unconfirmedRef = reactExports.useRef(unconfirmed);
  unconfirmedRef.current = unconfirmed;
  const load = reactExports.useCallback(async () => {
    const mayShow = answerOrderRef.current.begin();
    const outages = outagesRef.current;
    const request = new AbortController();
    openReadsRef.current.add(request);
    const readsNow = () => !awayRef.current && outages === outagesRef.current;
    try {
      const [effective, gate] = await withDeadline(Promise.all([
        fetchEffectiveExtensionControls(request.signal),
        fetchResolvedApprovalGate(() => fetchSettings({ signal: request.signal }))
      ]), PAGE_READ_LIMIT_MS);
      if (!mayShow() || !readsNow()) return false;
      setUnconfirmed(false);
      const gateReady = Boolean(gate?.configured && gate.enabled);
      if (protectionRepairView(effective.health, gateReady).action !== "repair") setProofOpen(false);
      setPage({
        kind: "ready",
        health: effective.health,
        gateReady,
        approvalGate: gate
      });
      return true;
    } catch (caught) {
      if (!mayShow()) return false;
      const message = caught instanceof Error ? caught.message : "";
      const oldStateHolds = proofOpenRef.current || readsNow() && !unconfirmedRef.current;
      setPage((current) => current.kind === "ready" && oldStateHolds ? current : { kind: "error", message });
      return false;
    } finally {
      request.abort();
      openReadsRef.current.delete(request);
    }
  }, []);
  reactExports.useEffect(() => {
    const openReads = openReadsRef.current;
    return () => openReads.forEach((request) => request.abort());
  }, []);
  reactExports.useEffect(() => {
    void load();
  }, [load, props.refreshKey]);
  const keepsChecking = page.kind === "ready" && unconfirmed && !guardAway;
  reactExports.useEffect(() => keepsChecking ? readUntilAnswered(load) : void 0, [keepsChecking, load]);
  const confirmRepair = reactExports.useCallback(async (credentials) => {
    setBusy(true);
    setError(null);
    try {
      const effective = await recoverExtensionControlAuthority(credentials);
      if (effective.health !== "protected") {
        setError("Guard could not verify repaired protection. Press Repair protection and try again.");
        return;
      }
      answerOrderRef.current.begin()();
      setProofOpen(false);
      setUnconfirmed(false);
      setPage({
        kind: "ready",
        health: "protected",
        gateReady: true,
        approvalGate: page.kind === "ready" ? page.approvalGate : null
      });
    } catch (caught) {
      setError(repairFailureMessage(caught));
    } finally {
      setBusy(false);
    }
  }, [page]);
  const unknownNow = (guardAway || unconfirmed) && !proofOpen && !busy;
  if (page.kind === "loading" || unknownNow && page.kind === "ready" || guardAway && page.kind === "error") {
    return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "mx-auto w-full max-w-prose pt-6", "aria-busy": !guardAway, "aria-labelledby": "protection-repair-heading", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("h1", { id: "protection-repair-heading", className: "text-2xl font-semibold text-brand-dark", children: "Repair protection" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-3 text-base leading-7 text-brand-dark/80", children: guardAway ? "Guard checks your trusted settings as soon as it answers." : "Checking protection status." })
    ] });
  }
  if (page.kind === "error") {
    const { detail, reference } = protectionCenterLoadError(page.message);
    return /* @__PURE__ */ jsxRuntimeExports.jsx("section", { className: "mx-auto w-full max-w-prose pt-6", "aria-label": "Repair protection", children: /* @__PURE__ */ jsxRuntimeExports.jsx(ExtensionsLoadError, { title: "Guard could not check protection", detail, reference, onRetry: load }) });
  }
  const view = protectionRepairView(page.health, page.gateReady);
  const buttonDisabled = busy;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "mx-auto w-full max-w-prose pt-6", "aria-labelledby": "protection-repair-heading", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("h1", { id: "protection-repair-heading", className: "text-2xl font-semibold text-balance text-brand-dark", children: view.title }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-3 max-w-prose text-base leading-7 text-brand-dark/80", children: view.body }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      "button",
      {
        type: "button",
        className: "mt-6 inline-flex min-h-11 w-full items-center justify-center rounded-xl bg-brand-blue px-4 text-sm font-semibold text-white hover:bg-brand-dark focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand-blue disabled:cursor-not-allowed disabled:opacity-60 sm:w-auto",
        disabled: buttonDisabled,
        "aria-busy": busy,
        onClick: () => {
          if (view.action === "repair") {
            setProofOpen(true);
            return;
          }
          if (view.action === "setup") {
            props.onNavigate("/settings");
            return;
          }
          if (view.action === "extensions") {
            props.onNavigate("/extensions");
            return;
          }
          props.onNavigate("/");
        },
        children: busy ? "Repairing…" : view.actionLabel
      }
    ),
    error ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", className: "mt-4 rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-sm leading-6 text-red-800", children: error }) : null,
    proofOpen && view.action === "repair" ? /* @__PURE__ */ jsxRuntimeExports.jsx(
      ApprovalProofModal,
      {
        title: "Repair protection",
        detail: "Rebuilding the trusted settings needs your approval password. Guard verifies the repair before protection changes unlock again.",
        confirmLabel: "Repair protection",
        approvalGate: page.approvalGate,
        requireFreshTotp: page.approvalGate?.totp_enabled === true,
        busy,
        busyLabel: "Repairing…",
        waitingFor: guardAway || unconfirmed ? "Guard is not answering. You can go on here as soon as it is back." : null,
        error,
        onCancel: () => {
          if (!busy) setProofOpen(false);
        },
        onConfirm: (credentials) => {
          void confirmRepair(credentials);
        }
      }
    ) : null
  ] });
}
export {
  PROTECTION_REPAIR_ROUTE,
  ProtectionRepairPage,
  protectionRepairView
};
