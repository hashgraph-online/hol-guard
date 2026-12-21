import { useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { ContextAssistanceApiError, fetchContextAssistance } from "./context-assistance/api";
import { FolderPickerDialog } from "./context-assistance/folder-picker";
import { grantContextWorkspace, listContextWorkspaces, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { fetchSettings } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";

export default function ProjectSetup({ app, name, settings, ready, refreshing }: {
  refreshing: boolean;
  app: string; name: string; settings: () => void; ready: (scope: ContextWorkspaceScope) => void;
}) {
  const request = useRef<AbortController | null>(null);
  const restoreFocus = useRef(false);
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig | null>(null);
  const [step, setStep] = useState<"idle" | "checking" | "pick" | "review" | "proof" | "approving" | "saving" | "unknown">("idle");
  const [path, setPath] = useState("");
  const [help, setHelp] = useState("");
  const [proofError, setProofError] = useState<string | null>(null);
  useEffect(() => () => request.current?.abort(), []);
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

  const receipt = useRef<ContextWorkspaceScope | null>(null);
  async function save(proof?: ContextProof) {
    if (refreshing || !path || (step !== "review" && step !== "proof" && step !== "unknown")) return;
    setProofError(null);
    setStep(step === "proof" ? "approving" : "saving");
    request.current = new AbortController();
    const { signal } = request.current;
    try {
      if (step !== "unknown") {
        receipt.current = null;
        receipt.current = await grantContextWorkspace(path, [], proof, signal, app);
      }
      const grant = receipt.current;
      const scopes = await listContextWorkspaces(signal);
      if (signal.aborted) return;
      const confirmed = scopes.find(s => s.workspace === path && s.app === app && !s.revoked && s.network_context_admission === true
        && (!grant || (s.scope_id === grant.scope_id && s.policy_revision === grant.policy_revision
          && grant.app === app && grant.workspace === path && !grant.revoked)));
      if (confirmed) {
        ready(confirmed);
        return;
      }
      if (step === "unknown" && !scopes.some(s => !s.revoked && s.app === app && s.workspace === path)) {
        setStep("review");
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
  const detail = "This lets " + name + " use Guard’s safety facts for this folder. No files are selected. You review notes before sharing.";
  if (step === "unknown") return <div>
    <p role="alert">Couldn’t confirm project access. Check the project list before trying again.</p>
    <ActionButton disabled={refreshing} onClick={() => void save()}>Refresh projects</ActionButton>
    <ActionButton variant="quiet" onClick={cancel}>Cancel project setup</ActionButton>
    <ActionButton variant="quiet" onClick={settings}>Open CIGAR settings</ActionButton>
  </div>;
  if (step === "review" || step === "proof" || step === "approving" || step === "saving") return <div className="space-y-2 py-2">
    <p className="break-all font-semibold" dir="auto">{path}</p>
    <p>{detail}</p>
    <div className="flex flex-wrap gap-2">
      <ActionButton autoFocus disabled={refreshing || step !== "review"} onClick={() => gate?.enabled ? setStep("proof") : void save()}>{label}</ActionButton>
      <ActionButton disabled={step !== "review"} variant="quiet" onClick={cancel}>Cancel project setup</ActionButton>
    </div>
    {step === "saving" && <p role="status">Checking project access…</p>}
    <SettingsSaveProofModal open={step === "proof" || step === "approving"} mode="verify-save" gate={gate} title={label}
      detail={path + " · " + detail} confirmLabel={label} error={proofError} pending={refreshing || step === "approving"}
      onCancel={() => { setProofError(null); setStep("review"); }} onConfirm={credentials => void save(credentials)} />
  </div>;
  return <>
    {help && <><p role="status">{help}</p><ActionButton onClick={settings}>Open CIGAR settings</ActionButton></>}
    <ActionButton variant="quiet" disabled={refreshing || step !== "idle"} onClick={() => void start()}
      ref={node => { if (node && restoreFocus.current) { restoreFocus.current = false; node.focus(); } }}>
      {step === "checking" ? "Checking project access…" : "Set up a project for " + name}
    </ActionButton>
    <FolderPickerDialog open={step === "pick"} initialPath={null} onCancel={cancel}
      onChoose={folder => { setPath(folder); setStep("review"); }} />
  </>;
}
