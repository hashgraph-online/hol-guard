import { useEffect, useId, useState } from "react";
import { ActionButton, Badge } from "./approval-center-primitives";
import { listContextWorkspaces, requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { fetchSettings, updateAgentNetworkContextProposal, type AgentNetworkContextProposal } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";

type Action = "admitted" | "rejected" | "reported";

export function NetworkContextPanel({ proposals, networkId, onUpdate, onRefresh }: {
  proposals: AgentNetworkContextProposal[];
  networkId: string;
  onUpdate: (id: string, state: Action) => void;
  onRefresh: () => void;
}) {
  const [scopes, setScopes] = useState<ContextWorkspaceScope[]>([]);
  const [scopeId, setScopeId] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<{ packageId: string; scopeId: string } | null>(null);
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const selectId = useId();
  const visible = proposals.filter((proposal) => proposal.verified_source?.network_id === networkId);
  const hasQuarantine = visible.some((proposal) => proposal.state === "quarantined");

  useEffect(() => {
    if (!hasQuarantine) return;
    const controller = new AbortController();
    void Promise.all([listContextWorkspaces(controller.signal), fetchSettings()]).then(([workspaces, settings]) => {
      if (controller.signal.aborted) return;
      setScopes(workspaces.filter((scope) => !scope.revoked && scope.app === "dashboard" && scope.network_context_admission === true));
      setGate(settings.settings.approval_gate ?? null);
    }).catch(() => {
      if (!controller.signal.aborted) setError("Start CIGAR and open a saved project to admit a package.");
    });
    return () => controller.abort();
  }, [hasQuarantine]);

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
      setConfirm(null);
    } catch (failure) {
      onRefresh();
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
    } catch {
      setError("Guard could not save the review. Refresh the Network and try again.");
    } finally {
      setBusy(null);
    }
  }

  if (visible.length === 0) {
    return <p className="mt-5 text-sm text-slate-500">No context packages have arrived in this Network.</p>;
  }
  return <div className="mt-5 space-y-3">
    {hasQuarantine && scopes.length > 0 ? <div>
      <label htmlFor={selectId} className="block text-sm font-medium text-brand-dark">CIGAR project</label>
      <select id={selectId} value={scopeId} onChange={(event) => setScopeId(event.target.value)}
        disabled={busy !== null || confirm !== null}
        className="mt-1 min-h-11 w-full max-w-lg rounded-lg border border-slate-300 bg-white px-3 text-sm text-brand-dark">
        <option value="">Choose a saved project</option>
        {scopes.map((scope) => <option key={scope.scope_id} value={scope.scope_id}>{scope.workspace}</option>)}
      </select>
    </div> : hasQuarantine && !error ? <p className="text-sm text-slate-600">Open a saved CIGAR project to admit a package.</p> : null}
    {error ? <p role="alert" className="text-sm text-amber-800">{error}</p> : null}
    {visible.map((proposal) => {
      const id = proposal.package.package_id;
      const destination = proposal.cigar_scope_id ?? scopeId;
      const canAdmit = destination !== "" && scopes.some((scope) => scope.scope_id === destination);
      const expired = Date.parse(proposal.package.expires_at) <= Date.now();
      return <div key={id} className="rounded-xl border border-slate-200 p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="break-words font-medium text-brand-dark">{id}</p>
            <p className="mt-1 text-sm text-slate-600">{proposal.package.disclosure_class} · revision {proposal.package.revision}</p>
          </div>
          <Badge tone={proposal.state === "admitted" ? "success" : proposal.state === "quarantined" ? "warning" : "info"}>
            {expired && proposal.state === "quarantined" ? "Expired" : proposal.state}
          </Badge>
        </div>
        {proposal.state === "quarantined" ? <div className="mt-3 flex flex-wrap gap-2">
          <ActionButton disabled={busy !== null || !canAdmit || (expired && !proposal.cigar_scope_id)}
            onClick={() => {
              if (gate?.enabled) setConfirm({ packageId: id, scopeId: destination });
              else void admit(id, destination);
            }}>{proposal.cigar_scope_id ? "Retry admission" : "Admit to CIGAR"}</ActionButton>
          <ActionButton variant="quiet" disabled={busy !== null || !!proposal.cigar_scope_id} onClick={() => void dismiss(id, "reject")}>Reject</ActionButton>
          <ActionButton variant="quiet" disabled={busy !== null || !!proposal.cigar_scope_id} onClick={() => void dismiss(id, "report")}>Report</ActionButton>
        </div> : null}
      </div>;
    })}
    <SettingsSaveProofModal open={confirm !== null} mode="verify-save" gate={gate} title="Confirm context admission"
      detail="Keep this encrypted package and its review receipt in the selected local CIGAR project."
      confirmLabel="Admit to CIGAR" pending={busy !== null} error={error}
      onCancel={() => { if (!busy) setConfirm(null); }}
      onConfirm={(proof) => { if (confirm) void admit(confirm.packageId, confirm.scopeId, proof); }} />
  </div>;
}
