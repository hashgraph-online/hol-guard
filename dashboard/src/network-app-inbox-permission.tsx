import { useLayoutEffect, useRef, useState, type ComponentType, type ReactNode } from "react";
import { ActionButton } from "./approval-center-primitives";
import { requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { fetchSettings, withLocalProtectionDeadline } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";

type Address = { key_id: string; uaid: string; local_label: string };
type Target = { network: string; device: string; epoch: number; route: Address; project: ContextWorkspaceScope; reread: () => void };

function Allow({ network, device, epoch, route, project, reread }: Target) {
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => pending.current?.abort(), []);
  const detail = "For one hour, any local app connected to Guard can send questions that name " + route.local_label
    + " to that agent. You review each question and reply in Clusters before the other app sees it. Its provider can read what you share. Other Cluster members have the group keys and could read a copy. This replaces your current choice of who answers and ends any pending app question. No files are attached.";
  async function save(proof?: ContextProof) {
    if (pending.current) return;
    const attempt = new AbortController();
    pending.current = attempt;
    setBusy(true);
    setError("");
    try {
      if (!proof) {
        const config = (await withLocalProtectionDeadline(signal =>
          fetchSettings({ signal: AbortSignal.any([signal, attempt.signal]) }), 12000, "Couldn’t load settings.")).settings.approval_gate;
        if (attempt.signal.aborted) return;
        if (config?.enabled) { setGate(config); return; }
      }
      await requestContextWorkspace("workspace-grant", {
        action: "allow_cluster_ask", network_id: network, device_ref: device, apps: [], workspace: project.workspace,
        inbox: { sender_scope: project.scope_id, route, epoch },
      }, proof, attempt.signal);
      setGate(undefined);
      reread();
    } catch {
      if (attempt.signal.aborted) return;
      setError("Couldn’t confirm access. Check the project and agent before trying again.");
      reread();
    } finally {
      pending.current = null;
      setBusy(false);
    }
  }
  return <>
    <p>{detail}</p>
    {error && <p role="alert">{error}</p>}
    <ActionButton disabled={busy || !!gate} onClick={() => void save()}>{busy ? "Checking…" : "Allow for one hour"}</ActionButton>
    {gate && <SettingsSaveProofModal open mode="verify-save" gate={gate} title={"Ask " + route.local_label + " from your apps"}
      detail={detail + " Project: " + project.workspace} confirmLabel="Allow for one hour" pending={busy} error={error || null}
      onCancel={() => setGate(undefined)} onConfirm={proof => void save(proof)} />}
  </>;
}

export function AppInboxPermission({ network, device, epoch, peers, senders, setup, projectChoice: ProjectChoice, reread }: {
  network: string; device: string; epoch?: number | null; peers: Address[]; senders: ContextWorkspaceScope[];
  setup: ReactNode; reread: () => void;
  projectChoice: ComponentType<{ label: string; senders: ContextWorkspaceScope[]; selected?: ContextWorkspaceScope; onChange: (scope: string) => void }>;
}) {
  const [open, setOpen] = useState(false);
  const [target, pick] = useState("");
  const [scope, choose] = useState("");
  const route = peers.find(p => JSON.stringify(p) === target);
  const project = senders.find(s => s.scope_id === scope);
  return <details className="rounded-lg border border-slate-200 px-3 text-sm text-brand-dark" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary className="cursor-pointer py-3 font-medium">Ask a cloud agent from your local apps</summary>
    {open && <div className="space-y-3 pb-3">
      <label className="block">Who should answer?
        <select className="mt-1 block w-full rounded-lg border bg-white p-2" value={route ? target : ""} onChange={e => pick(e.target.value)}>
          <option value="">Choose an agent</option>
          {peers.map(p => <option key={p.key_id} value={JSON.stringify(p)}>{p.local_label}</option>)}
        </select>
      </label>
      {senders.length ? <ProjectChoice label="Project for app questions" senders={senders} selected={project} onChange={choose} /> : setup}
      {epoch == null && <p role="status">Checking membership…</p>}
      {route && project && epoch != null && <Allow key={JSON.stringify([network, device, epoch, target, scope, project.workspace, project.policy_revision])}
        {...{ network, device, epoch, route, project, reread }} />}
    </div>}
  </details>;
}
