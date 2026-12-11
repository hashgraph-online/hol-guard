import { useCallback, useEffect, useId, useRef, useState } from "react";
import { ActionButton, Badge } from "./approval-center-primitives";
import { listContextWorkspaces, requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { fetchSettings, previewAgentNetworkContext, updateAgentNetworkContextProposal, type AgentNetworkContextProposal, type AgentNetworkContextRecipient, type AgentNetworkPendingContextSend } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";
import { NetworkContextComposer } from "./network-context-composer";

type Action = "admitted" | "rejected" | "reported";

function isReviewable(proposal?: AgentNetworkContextProposal): boolean {
  return proposal?.state === "quarantined"
    && !!proposal.verified_source
    && Date.parse(proposal.package.expires_at) > Date.now();
}

export function NetworkContextPanel({ proposals, networkId, recipients, pendingSends, onOutboxChange, onUpdate, onRefresh }: {
  proposals: AgentNetworkContextProposal[];
  networkId: string;
  recipients: AgentNetworkContextRecipient[];
  pendingSends?: AgentNetworkPendingContextSend[];
  onOutboxChange: () => void;
  onUpdate: (id: string, state: Action) => void;
  onRefresh: () => void;
}) {
  const [workspaces, setWorkspaces] = useState<ContextWorkspaceScope[]>([]);
  const [scopeId, setScopeId] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<{ packageId: string; scopeId: string } | null>(null);
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [projectStatus, setProjectStatus] = useState<"loading" | "ready" | "unavailable">("loading");
  const [preview, setPreview] = useState<{ networkId: string; packageId: string; documents: { id: string; text: string }[] } | null>(null);
  const previewRequest = useRef<AbortController | null>(null);
  const projectsRequest = useRef<AbortController | null>(null);
  const selectId = useId();
  const hasRecipients = recipients.length > 0;
  const scopes = workspaces.filter((scope) => scope.network_context_admission === true);
  const visible = proposals.filter((proposal) => !proposal.verified_source || proposal.verified_source.network_id === networkId);
  const hasQuarantine = visible.some(isReviewable);
  const previewProposal = visible.find((proposal) => proposal.package.package_id === preview?.packageId);
  const confirmProposal = visible.find((proposal) => proposal.package.package_id === confirm?.packageId);
  const confirmProject = scopes.find((scope) => scope.scope_id === confirm?.scopeId);

  const confirmationCurrent = useCallback(() => {
    return isReviewable(confirmProposal) && !!confirmProject
      && (!confirmProposal?.cigar_scope_id || confirmProposal.cigar_scope_id === confirmProject.network_context_workspace_id);
  }, [confirmProposal, confirmProject]);

  useEffect(() => () => previewRequest.current?.abort(), [networkId]);

  useEffect(() => {
    if (!preview && !confirm) return;
    function checkReview() {
      if (preview && !isReviewable(previewProposal)) {
        previewRequest.current?.abort();
        setPreview(null);
      }
      if (confirm && !confirmationCurrent()) {
        setConfirm(null);
        setError("This package or project changed. Review it again before admitting.");
      }
    }
    checkReview();
    const deadlines = [previewProposal, confirmProposal].flatMap((proposal) => {
      const expires = Date.parse(proposal?.package.expires_at ?? "");
      return expires > Date.now() ? [expires] : [];
    });
    const timer = deadlines.length > 0
      ? window.setTimeout(checkReview, Math.min(...deadlines) - Date.now())
      : null;
    document.addEventListener("visibilitychange", checkReview);
    return () => {
      if (timer !== null) window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", checkReview);
    };
  }, [preview, confirm, previewProposal, confirmProposal, confirmationCurrent]);

  const refreshProjects = useCallback(() => {
    projectsRequest.current?.abort();
    const controller = new AbortController();
    projectsRequest.current = controller;
    setProjectStatus("loading");
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12_000)]);
    void Promise.all([listContextWorkspaces(signal), fetchSettings({ signal })]).then(([workspaces, settings]) => {
      if (controller.signal.aborted) return;
      const activeWorkspaces = workspaces.filter((scope) => !scope.revoked);
      const activeScopes = activeWorkspaces.filter((scope) => scope.network_context_admission === true);
      setWorkspaces(activeWorkspaces);
      setScopeId((selected) => activeScopes.some((scope) => scope.scope_id === selected) ? selected : "");
      setConfirm((pending) => {
        if (!pending || !activeScopes.some((scope) => scope.scope_id === pending.scopeId)) return null;
        return pending;
      });
      setGate(settings.settings.approval_gate ?? null);
      setProjectStatus("ready");
    }).catch(() => {
      if (controller.signal.aborted) return;
      setWorkspaces([]);
      setScopeId("");
      setConfirm(null);
      setProjectStatus("unavailable");
    });
  }, []);

  useEffect(() => {
    if (!hasQuarantine && !hasRecipients) return;
    refreshProjects();
    function onFocus() {
      if (document.visibilityState === "visible") refreshProjects();
    }
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onFocus);
    return () => {
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onFocus);
      projectsRequest.current?.abort();
    };
  }, [hasQuarantine, hasRecipients, refreshProjects]);

  async function admit(packageId: string, destination: string, proof?: ContextProof) {
    setBusy(packageId);
    setError(null);
    try {
      const result = await requestContextWorkspace("workspace-grant", {
        action: "admit_network_context",
        scope_id: destination,
        package_id: packageId,
      }, proof);
      if (result.package_id !== packageId || result.state !== "admitted") {
        throw new Error("CIGAR did not confirm admission. Try again in the same project.");
      }
      onUpdate(packageId, "admitted");
      setPreview(null);
      setConfirm(null);
    } catch (failure) {
      onRefresh();
      refreshProjects();
      setConfirm(null);
      setError(failure instanceof Error ? failure.message : "CIGAR could not admit the package.");
    } finally {
      setBusy(null);
    }
  }

  async function dismiss(packageId: string, action: "reject" | "report") {
    setBusy(packageId);
    setError(null);
    try {
      await updateAgentNetworkContextProposal(packageId, action);
      onUpdate(packageId, action === "reject" ? "rejected" : "reported");
      setPreview(null);
    } catch {
      setError("Guard could not save the review. Refresh the Network and try again.");
    } finally {
      setBusy(null);
    }
  }

  async function showPreview(packageId: string) {
    previewRequest.current?.abort();
    const controller = new AbortController();
    previewRequest.current = controller;
    setPreview(null);
    setBusy(packageId);
    setError(null);
    try {
      const result = await previewAgentNetworkContext(packageId, controller.signal);
      if (!controller.signal.aborted && result.package_id === packageId) {
        setPreview({ networkId, packageId, documents: result.documents });
      }
    } catch {
      if (!controller.signal.aborted) setError("This package is no longer available to preview.");
    } finally {
      if (previewRequest.current === controller) setBusy(null);
    }
  }

  let projectHint = "Open a saved CIGAR project to admit a package.";
  if (workspaces.some((scope) => scope.network_context_workspace_id)) {
    projectHint = "Update CIGAR and reopen the project to admit Network evidence.";
  }
  if (projectStatus === "loading") projectHint = "Checking for saved CIGAR projects…";
  if (projectStatus === "unavailable") projectHint = "Saved CIGAR projects are unavailable.";
  return <div className="mt-5 space-y-3">
    <NetworkContextComposer networkId={networkId} recipients={recipients} pendingSends={pendingSends} onOutboxChange={onOutboxChange}
      workspaces={workspaces.filter((scope) => scope.app === "dashboard")} gate={gate} />
    {visible.length === 0 && <p className="text-sm text-slate-500">No context packages have arrived in this Network.</p>}
    {hasQuarantine && scopes.length > 0 && <div>
      <label htmlFor={selectId} className="block text-sm font-medium text-brand-dark">CIGAR project</label>
      <select id={selectId} value={scopeId} onChange={(event) => setScopeId(event.target.value)}
        disabled={busy !== null || confirm !== null || projectStatus !== "ready"}
        className="mt-1 min-h-11 w-full max-w-lg rounded-lg border border-slate-300 bg-white px-3 text-sm text-brand-dark">
        <option value="">Choose a saved project</option>
        {scopes.map((scope) => <option key={scope.scope_id} value={scope.scope_id}>{scope.workspace} · {scope.app}</option>)}
      </select>
    </div>}
    {hasQuarantine && scopes.length === 0 && <div className="flex flex-wrap items-center gap-2">
      <p role="status" className="text-sm text-slate-600">{projectHint}</p>
      <ActionButton variant="quiet" onClick={refreshProjects} disabled={projectStatus === "loading"}>Refresh projects</ActionButton>
    </div>}
    {error ? <p role="alert" className="text-sm text-amber-800">{error}</p> : null}
    {visible.map((proposal) => {
      const id = proposal.package.package_id;
      const restoredScope = proposal.cigar_scope_id
        ? scopes.find((scope) => scope.network_context_workspace_id === proposal.cigar_scope_id)
        : null;
      const destination = proposal.cigar_scope_id ? restoredScope?.scope_id ?? "" : scopeId;
      const canAdmit = projectStatus === "ready" && destination !== "" && scopes.some((scope) => scope.scope_id === destination);
      const expired = Date.parse(proposal.package.expires_at) <= Date.now();
      const shown = preview?.networkId === networkId && preview.packageId === id && !expired
        && proposal.state === "quarantined";
      let tone: "success" | "warning" | "info" = "info";
      if (proposal.state === "admitted") tone = "success";
      if (proposal.state === "quarantined") tone = "warning";
      return <div key={id} className="rounded-xl border border-slate-200 p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="break-words font-medium text-brand-dark">{id}</p>
            <p className="mt-1 text-sm text-slate-600">{proposal.package.disclosure_class} · revision {proposal.package.revision}</p>
            {!proposal.verified_source && <p className="mt-1 text-sm text-slate-600">Locally staged · Sender unverified</p>}
            {restoredScope && proposal.state === "quarantined" && <p className="mt-1 text-sm text-slate-600">Bound project · {restoredScope.workspace}</p>}
          </div>
          <Badge tone={tone}>
            {expired && proposal.state === "quarantined" ? "Expired" : proposal.state}
          </Badge>
        </div>
        {proposal.state === "quarantined" ? <div className="mt-3 flex flex-wrap gap-2">
          {proposal.contains_local_evidence && <ActionButton variant="quiet" disabled={busy !== null || expired}
            onClick={() => { if (shown) setPreview(null); else void showPreview(id); }}>
            {shown ? "Hide preview" : "Preview evidence"}
          </ActionButton>}
          {proposal.verified_source && <ActionButton disabled={busy !== null || !canAdmit || expired}
            onClick={() => {
              if (gate?.enabled) setConfirm({ packageId: id, scopeId: destination });
              else void admit(id, destination);
            }}>{proposal.cigar_scope_id ? "Retry admission" : "Admit to CIGAR"}</ActionButton>}
          <ActionButton variant="quiet" disabled={busy !== null} onClick={() => void dismiss(id, "reject")}>
            {proposal.cigar_scope_id ? "Discard local review" : "Reject"}
          </ActionButton>
          <ActionButton variant="quiet" disabled={busy !== null} onClick={() => void dismiss(id, "report")}>Report</ActionButton>
        </div> : null}
        {proposal.state === "quarantined" && proposal.cigar_scope_id && !restoredScope &&
          <p className="mt-2 text-sm text-slate-600">Reopen the original CIGAR project to retry admission.</p>}
        {shown && <div className="mt-3 rounded-lg bg-slate-50 p-3">
          <p className="mb-2 text-sm font-medium">Evidence provided by this agent</p>
          {preview.documents.map((document) => <pre key={document.id} className="max-h-64 overflow-auto whitespace-pre-wrap break-words text-sm">{document.text}</pre>)}
        </div>}
      </div>;
    })}
    <SettingsSaveProofModal open={confirm !== null} mode="verify-save" gate={gate} title="Confirm context admission"
      detail={confirmProject ? `Import evidence into ${confirmProject.workspace}. Agents with project access can use it while the sender remains in the Network and the package is current.` : "Review the destination project before admitting evidence."}
      confirmLabel="Admit to CIGAR" pending={busy !== null || projectStatus !== "ready"} error={error}
      onCancel={() => { if (!busy) setConfirm(null); }}
      onConfirm={(proof) => {
        if (confirm && confirmationCurrent()) void admit(confirm.packageId, confirm.scopeId, proof);
      }} />
  </div>;
}
