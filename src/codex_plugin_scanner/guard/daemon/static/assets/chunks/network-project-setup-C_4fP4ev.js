import { r as reactExports, j as jsxRuntimeExports, A as ActionButton, S as SettingsSaveProofModal, f as fetchContextAssistance, x as fetchSettings, l as listContextWorkspaces, cd as manageContextWorkspace, c1 as grantContextWorkspace, c3 as ContextAssistanceApiError } from "../guard-dashboard.js";
import { F as FolderPickerDialog } from "./folder-picker-Bg3fpVxP.js";
function ProjectSetup({ app, name, settings, ready, refreshing }) {
  const request = reactExports.useRef(null);
  const restoreFocus = reactExports.useRef(false);
  const [gate, setGate] = reactExports.useState(null);
  const [step, setStep] = reactExports.useState("idle");
  const [revokedId, setRevokedId] = reactExports.useState("");
  const [path, setPath] = reactExports.useState("");
  const [help, setHelp] = reactExports.useState("");
  const [proofError, setProofError] = reactExports.useState(null);
  reactExports.useEffect(() => () => request.current?.abort(), []);
  function cancel() {
    restoreFocus.current = true;
    setPath("");
    setStep("idle");
  }
  async function start() {
    setStep("checking");
    setHelp("");
    request.current = new AbortController();
    const { signal } = request.current;
    try {
      const [status, config] = await Promise.all([fetchContextAssistance(signal), fetchSettings({ signal })]);
      if (signal.aborted) return;
      const { features, storage } = status.effective_preferences;
      if (!status.effective_enabled) setHelp("Turn on CIGAR to use project notes.");
      else if (!features.agent_context) setHelp("Turn on “Context for AI apps” in CIGAR.");
      else if (!features.shared_agents) setHelp("Turn on “Share context between paired AI connections” in CIGAR.");
      else if (storage.mode !== "sqlite") setHelp("In CIGAR, open More settings → Evidence storage and choose “Save evidence locally”.");
      else {
        setGate(config.settings.approval_gate ?? null);
        setStep("pick");
        return;
      }
    } catch {
      if (signal.aborted) return;
      setHelp("Couldn’t check project access. Check that CIGAR is running and try again.");
    }
    setStep("idle");
  }
  const receipt = reactExports.useRef(null);
  async function chooseFolder(folder) {
    receipt.current = null;
    setPath(folder);
    setStep("checking");
    request.current = new AbortController();
    const { signal } = request.current;
    try {
      const scopes = await listContextWorkspaces(signal);
      if (signal.aborted) return;
      const old = scopes.find((s) => s.workspace === folder && s.app === app && s.revoked);
      if (old) setRevokedId(old.scope_id);
      setStep(old ? "revoked" : "review");
    } catch {
      if (!signal.aborted) setStep("unknown");
    }
  }
  async function save(proof) {
    if (refreshing || !path || step !== "review" && step !== "proof" && step !== "unknown" && step !== "revoked") return;
    setProofError(null);
    setStep(step === "proof" ? "approving" : "saving");
    request.current = new AbortController();
    const { signal } = request.current;
    try {
      if (step === "revoked") {
        const current = await listContextWorkspaces(signal);
        if (!signal.aborted && current.some((s) => s.scope_id === revokedId && s.revoked && s.workspace === path && s.app === app)) {
          await manageContextWorkspace("revoke", revokedId, void 0, signal);
        }
      } else if (step !== "unknown") {
        receipt.current = null;
        receipt.current = await grantContextWorkspace(path, [], proof, signal, app);
      }
      const grant = receipt.current;
      const scopes = await listContextWorkspaces(signal);
      if (signal.aborted) return;
      const confirmed = scopes.find((s) => s.workspace === path && s.app === app && !s.revoked && s.network_context_admission === true && (!grant || s.scope_id === grant.scope_id && s.policy_revision === grant.policy_revision && grant.app === app && grant.workspace === path && !grant.revoked));
      if (confirmed) {
        ready(confirmed);
        return;
      }
      if (step === "unknown" || step === "revoked") {
        const existing = scopes.find((s) => s.app === app && s.workspace === path);
        if (existing?.revoked) setRevokedId(existing.scope_id);
        setStep(!existing ? "review" : existing.revoked ? "revoked" : "unknown");
        return;
      }
    } catch (error) {
      if (signal.aborted) return;
      if (step === "proof" && !receipt.current && error instanceof ContextAssistanceApiError && error.code.includes("approval_gate")) {
        setProofError(error.message);
        setStep("proof");
        return;
      }
    }
    setStep("unknown");
  }
  const label = "Use project for " + name;
  if (step === "revoked") return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 py-2", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "break-all font-semibold", dir: "auto", children: path }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
      "Access for ",
      name,
      " ended. Remove its inactive entry to set up this folder again. This keeps your files and doesn’t grant new access."
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: refreshing, onClick: () => void save(), children: "Remove inactive entry" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: cancel, children: "Cancel project setup" })
  ] });
  const detail = "This lets " + name + " use Guard’s safety facts for this folder. No files are selected. You review notes before sharing.";
  if (step === "unknown") return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "Couldn’t confirm project access. Check the project list before trying again." }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: refreshing, onClick: () => void save(), children: "Refresh projects" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: cancel, children: "Cancel project setup" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: settings, children: "Open CIGAR settings" })
  ] });
  if (step === "review" || step === "proof" || step === "approving" || step === "saving") return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 py-2", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "break-all font-semibold", dir: "auto", children: path }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: detail }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap gap-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { autoFocus: true, disabled: refreshing || step !== "review", onClick: () => gate?.enabled ? setStep("proof") : void save(), children: label }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: step !== "review", variant: "quiet", onClick: cancel, children: "Cancel project setup" })
    ] }),
    step === "saving" && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Checking project access…" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      SettingsSaveProofModal,
      {
        open: step === "proof" || step === "approving",
        mode: "verify-save",
        gate,
        title: label,
        detail: path + " · " + detail,
        confirmLabel: label,
        error: proofError,
        pending: refreshing || step === "approving",
        onCancel: () => {
          setProofError(null);
          setStep("review");
        },
        onConfirm: (credentials) => void save(credentials)
      }
    )
  ] });
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    help && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: help }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { onClick: settings, children: "Open CIGAR settings" })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      ActionButton,
      {
        variant: "quiet",
        disabled: refreshing || step !== "idle",
        onClick: () => void start(),
        ref: (node) => {
          if (node && restoreFocus.current) {
            restoreFocus.current = false;
            node.focus();
          }
        },
        children: step === "checking" ? "Checking project access…" : "Set up a project for " + name
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      FolderPickerDialog,
      {
        open: step === "pick",
        initialPath: null,
        onCancel: cancel,
        onChoose: (folder) => void chooseFolder(folder)
      }
    )
  ] });
}
export {
  ProjectSetup as default
};
