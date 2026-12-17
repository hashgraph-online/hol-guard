import { r as reactExports, l as listContextWorkspaces, w as fetchSettings, j as jsxRuntimeExports, bI as GuardModalLayer, A as ActionButton, s as ask, S as SettingsSaveProofModal, c3 as ContextAssistanceApiError } from "../guard-dashboard.js";
import { r as readSwarm } from "./api-COkswn56.js";
import { AgentComposer } from "./composer-DyBvVt-l.js";
import "./swarm-Ca_1fpkG.js";
import "./work-DPWaZlHI.js";
import "./swarm-handoff-BIqKreGh.js";
const digest = (value) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
function NetworkRun({ work, onClose, onSubmitted, onNavigate }) {
  const [setup, setSetup] = reactExports.useState();
  const [review, setReview] = reactExports.useState();
  const [notice, setNotice] = reactExports.useState("");
  const [pending, setPending] = reactExports.useState(false);
  const [proofError, setProofError] = reactExports.useState(null);
  const sent = reactExports.useRef(false);
  const submission = reactExports.useRef(null);
  reactExports.useEffect(() => () => submission.current?.abort(), []);
  const deadline = Date.parse(work.deadline_at);
  const plan = work.mode === "plan";
  reactExports.useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    void Promise.all([listContextWorkspaces(signal), readSwarm(signal), fetchSettings({ signal })]).then(([scopes, snapshot, settings]) => {
      if (signal.aborted) return;
      const gate = settings.settings.approval_gate;
      if (plan && !snapshot.adapters.some((a) => a.id === "claude-code" && a.installed && a.launch_supported)) {
        setNotice("Planning requires Claude Code with tool restrictions on this device. Guard won’t substitute an unrestricted run.");
        return;
      }
      if (!gate?.enabled || !gate.configured || gate.fail_closed) {
        setNotice("Set up your approval proof in Guard Settings before running delegated work.");
        return;
      }
      const scope = scopes.find((s) => s.app === "dashboard" && !s.revoked && s.network_context_workspace_id && s.network_context_workspace_id === work.origin?.scope_id);
      if (scope && !scope.network_context_admission) {
        setNotice("This project can’t admit Cluster evidence. Check the CIGAR version and persistent storage, then reopen the project.");
        return;
      }
      if (scope && !scope.network_execution_verified) {
        setNotice("CIGAR hasn’t verified local execution on this device. Check Execution Context in Settings before starting work.");
        return;
      }
      const file = scope?.sources.find((s) => digest(s.sha256) && s.sha256 === work.capability_pack_digest);
      if (!scope || !file) {
        setNotice("Open the original project in CIGAR and check the approved capability file. Its contents must still match the request.");
        return;
      }
      setSetup({ scopeId: scope.scope_id, workspace: scope.workspace, pack: file.path, snapshot, gate });
    }).catch(() => {
      if (!signal.aborted) setNotice("Guard could not read this device’s projects or agents. Reconnect and try again.");
    });
    return () => controller.abort();
  }, [work.origin?.scope_id, work.capability_pack_digest, plan]);
  reactExports.useEffect(() => {
    if (!review) return;
    const timer = window.setTimeout(() => {
      submission.current?.abort();
      if (sent.current) {
        onSubmitted(true);
        return;
      }
      setNotice("This review expired. Close it and prepare the run again.");
    }, Math.max(0, Math.min(review.expires, deadline) - Date.now()));
    return () => window.clearTimeout(timer);
  }, [deadline, review, onSubmitted]);
  if (notice || !setup) return /* @__PURE__ */ jsxRuntimeExports.jsxs(GuardModalLayer, { ariaLabel: "Local run setup", panelClassName: "swarm-composer", onClose, children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { children: plan ? "Set up plan" : "Set up run" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "my-4", role: notice ? "alert" : "status", children: notice || "Checking local project access…" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { onClick: onClose, children: "Close" })
  ] });
  if (!review) return /* @__PURE__ */ jsxRuntimeExports.jsx(
    AgentComposer,
    {
      snapshot: setup.snapshot,
      stale: false,
      initialProject: setup.workspace,
      plan,
      onClose,
      onNavigate,
      onReview: async (draft2) => {
        const started = Date.now();
        const result = await ask("workspace-access", {
          action: "prepare_network_work",
          scope_id: setup.scopeId,
          work_id: work.work_id,
          launch: draft2
        });
        const echo = result.launch;
        if (!digest(result.review_id) || !digest(result.review_digest) || result.expires_in_seconds !== 120 || echo?.request_id !== draft2.request_id || echo.epoch !== draft2.epoch || echo.workspace !== setup.workspace || echo.task !== draft2.task || echo.harness !== draft2.harness || echo.model !== draft2.model || JSON.stringify(echo.blocked) !== JSON.stringify(draft2.blocked)) throw new Error("Review changed");
        setReview({ id: result.review_id, digest: result.review_digest, expires: started + 12e4, draft: draft2 });
      }
    }
  );
  const { draft } = review;
  const confirm = async (proof) => {
    if (sent.current || Date.now() >= Math.min(deadline, review.expires)) return;
    sent.current = true;
    const controller = new AbortController();
    submission.current = controller;
    setPending(true);
    setProofError(null);
    try {
      await ask("workspace-grant", {
        action: "launch_network_work",
        scope_id: setup.scopeId,
        review_id: review.id,
        review_digest: review.digest
      }, proof, controller.signal);
      if (!controller.signal.aborted) onSubmitted(false);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof ContextAssistanceApiError && (error.code.startsWith("approval_gate_") || error.code === "native_approval_gate_unavailable")) {
        sent.current = false;
        setPending(false);
        setProofError(error.message);
        return;
      }
      onSubmitted(true);
    }
  };
  return /* @__PURE__ */ jsxRuntimeExports.jsx(
    SettingsSaveProofModal,
    {
      open: true,
      mode: "verify-save",
      gate: setup.gate,
      title: plan ? "Approve one planning turn" : "Approve one local turn",
      detail: [
        "From " + work.origin?.sender_key_id + " on " + work.origin?.network_id,
        draft.harness + (draft.model ? " · " + draft.model : "") + " in " + draft.workspace,
        ...plan ? ["Built-in tools, skills and MCP tools are disabled. Project instructions and local hooks still apply."] : [],
        "Capability file · " + setup.pack,
        "Up to " + work.budget_units + " seconds · Ends by " + new Date(deadline).toLocaleString(),
        ...draft.blocked?.length ? ["Blocked paths · " + draft.blocked.join(", ")] : [],
        "Local instructions",
        draft.task
      ].join("\n"),
      confirmLabel: plan ? "Approve plan once" : "Approve and run once",
      pending,
      error: proofError,
      onCancel: () => {
        if (!sent.current) onClose();
      },
      onConfirm: (proof) => void confirm(proof)
    }
  );
}
export {
  NetworkRun as default
};
