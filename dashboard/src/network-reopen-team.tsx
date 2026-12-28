import { useLayoutEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import type { ContextProof, ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { setupClusterTeam } from "./network-project-sessions";
import { folderName, type Recipient } from "./network-thread-recipients";
import { name, type Thread } from "./network-thread-transcript";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";

export function ReopenTeam({ thread, network, device, apps, projects, connection, choose, setBusy, focus }: {
  thread: Thread;
  network: string;
  device: string;
  apps: string[];
  projects: ContextWorkspaceScope[];
  connection: { approval?: GuardApprovalGatePublicConfig | null; refresh: () => void };
  choose: (next: Recipient[]) => boolean;
  setBusy: (busy: boolean) => void;
  focus: () => void;
}) {
  const [confirm, setConfirm] = useState(false);
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);
  const active = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => active.current?.abort(), []);
  const folder = thread.folders?.[0];
  const team = thread.participants;
  if (!folder || thread.folders?.length !== team.length || !thread.folders.every((path) => path === folder)
    || !team.every((app) => apps.includes(app)) || connection.approval === undefined
    || projects.some((p) => p.workspace === folder && team.includes(p.app))) return null;

  const label = "Use this team again";
  const names = team.map(name).join(" → ");
  async function reopen(path: string, proof?: ContextProof) {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setFailed(false);
    setPending(true);
    setBusy(true);
    try {
      const result = await setupClusterTeam(
        { network, device, apps: team, previousThread: thread.thread_id },
        path, false, proof, controller.signal,
      );
      if (controller.signal.aborted) return;
      if (typeof result === "string" || !choose(result)) throw new Error();
      requestAnimationFrame(focus);
    } catch {
      setFailed(true);
    } finally {
      active.current = null;
      setPending(false);
      setBusy(false);
      setConfirm(false);
      connection.refresh();
    }
  }
  return (
    <div className="space-y-2 rounded-xl bg-blue-50 p-3 text-sm">
      <p className="font-semibold">{names}</p>
      <details>
        <summary className="cursor-pointer break-words">Project · <bdi>{folderName(folder)}</bdi></summary>
        <bdi className="break-all">{folder}</bdi>
      </details>
      <p>Reopen each agent’s own notes. You choose when to send.</p>
      {team.some(app => app === "grok-bot" || app === "muse-cloud") && <p>Cloud accounts stay disconnected.</p>}
      <ActionButton disabled={pending} onClick={() => connection.approval?.enabled ? setConfirm(true) : void reopen(folder)}>
        {pending ? "Opening notes…" : label}
      </ActionButton>
      {failed && <p role="alert">Couldn’t reopen these notes. Choose the project again in Add an agent.</p>}
      {confirm && connection.approval && <SettingsSaveProofModal open mode="verify-save" gate={connection.approval}
        title={label} detail={names + " · Project notes · " + folder} confirmLabel={label} pending={pending} error={null}
        onCancel={() => setConfirm(false)} onConfirm={(proof) => void reopen(folder, proof)} />}
    </div>
  );
}
