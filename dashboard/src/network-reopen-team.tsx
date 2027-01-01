import { lazy, Suspense, useLayoutEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { ContextAssistanceApiError } from "./context-assistance/api";
import type { ContextProof, ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { setupClusterTeam } from "./network-project-sessions";
import { folderName, type Recipient } from "./network-thread-recipients";
import { name, type Thread } from "./network-thread-transcript";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";

const ProjectSetup = lazy(() => import("./network-project-setup"));

export function TeamFolder({ network, device, apps, settings, choose, refresh, refreshing, enough, focus, linked }: {
  linked?: boolean;
  network: string;
  device: string;
  apps: string[];
  settings: () => void;
  choose: (team: Recipient[]) => boolean;
  refresh: () => void;
  refreshing: boolean;
  enough: boolean;
  focus: () => void;
}) {
  // A roster poll can see the new scopes before the grant response arrives.
  const [saving, setSaving] = useState(false);
  if (enough && !saving) return null;
  const local = (app: string) => Number(app !== "grok-bot" && app !== "muse-cloud");
  const team = [...new Set(apps)].filter(app => !linked || app === "codex").sort((a, b) => local(a) - local(b));
  if (team.length < (linked ? 1 : 2) || team.length > 4) return null;
  const names = new Intl.ListFormat("en").format(team.map(name));
  return (
    <Suspense fallback={<p>Opening project setup…</p>}>
      <p className="text-sm text-slate-600">{linked ? "To include Codex, choose its project. Your cloud agents don’t need a folder here." : "Choose a project for " + names + "."}</p>
      <ProjectSetup key={JSON.stringify([network, device, team])} app={team[0]} name={names} settings={settings}
        team={{ network, device, apps: team, onSaving: setSaving }} refreshing={refreshing}
        ready={(_, scopes) => {
          if (scopes && choose(scopes)) requestAnimationFrame(focus);
          refresh();
        }} />
    </Suspense>
  );
}

export function ReopenTeam({ thread, network, device, apps, previous, ready, connection, choose, setBusy, focus }: {
  thread: Thread;
  network: string;
  device: string;
  apps: string[];
  previous?: (ContextWorkspaceScope | undefined)[];
  ready: boolean;
  connection: { allProjects: ContextWorkspaceScope[]; approval?: GuardApprovalGatePublicConfig | null; refresh: () => void };
  choose: (next: Recipient[]) => boolean;
  setBusy: (busy: boolean) => void;
  focus: () => void;
}) {
  const [confirm, setConfirm] = useState<GuardApprovalGatePublicConfig>();
  const [proofError, setProofError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);
  const active = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => active.current?.abort(), []);
  const offset = thread.inbox_names?.length ?? 0;
  const folder = thread.folders?.[offset];
  const team = thread.participants.slice(offset);
  if (offset && (team.length !== 1 || team[0] !== "codex" || !thread.ended)) return null;
  if (!folder || thread.folders?.length !== thread.participants.length || !thread.folders.slice(offset).every((path) => path === folder)) return null;
  const opened = previous?.slice(offset).filter((p): p is ContextWorkspaceScope => !!p && p.workspace === folder && (team.length === 1 || !p.sources.length));
  const available = opened?.length === team.length;
  if (offset && available) return null;
  // Larger conversations can reuse open projects, but a single setup
  // request can only grant one to four distinct apps.
  if (!available && (team.length < 1 || team.length > 4 || new Set(team).size !== team.length)) return null;
  const occupied = connection.allProjects.some((p) => p.workspace === folder && team.includes(p.app));
  const enabled = ready && team.every((app) => apps.includes(app)) && connection.approval !== undefined;
  if (!pending && !confirm && (!enabled || (occupied && !available && !failed))) return null;

  const label = offset ? "Reconnect Codex" : team.length === 1 ? `Ask ${name(team[0])} again` : "Use this team again";
  let hint = available ? "Use the same reply order." : "Reopen each agent’s own notes.";
  if (team.length === 1) hint = available ? "Use the same project." : "Reopen project notes only.";
  if (offset) hint = "Let Codex use its previous project notes again. No files are shared.";
  const names = team.map(name).join(" → ");
  function start(path: string) {
    if (available && opened) {
      if (choose(opened)) requestAnimationFrame(focus);
    } else if (connection.approval?.enabled) {
      setProofError(null);
      setConfirm(connection.approval);
    } else void reopen(path);
  }
  async function reopen(path: string, proof?: ContextProof) {
    if (active.current || !enabled) return;
    const controller = new AbortController();
    active.current = controller;
    setFailed(false);
    setProofError(null);
    setPending(true);
    setBusy(true);
    try {
      const result = await setupClusterTeam(
        { network, device, apps: team, previousThread: thread.thread_id },
        path, proof, controller.signal,
      );
      if (controller.signal.aborted) return;
      if (typeof result === "string" || !choose(result)) throw new Error();
      requestAnimationFrame(focus);
      setConfirm(undefined);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (confirm && error instanceof ContextAssistanceApiError && error.code.includes("approval_gate")) {
        setProofError(error.message);
        return;
      }
      setConfirm(undefined);
      setFailed(true);
    } finally {
      active.current = null;
      setPending(false);
      setBusy(false);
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
      <p>{hint} You choose when to send.</p>
      {!available && team.some(app => app === "grok-bot" || app === "muse-cloud") && <p>Cloud accounts stay disconnected.</p>}
      <ActionButton disabled={pending || !enabled || (occupied && !available)} onClick={() => start(folder)}>
        {pending ? "Opening notes…" : label}
      </ActionButton>
      {failed && !available && <p role="alert">Couldn’t reopen these notes. Choose the project again in Add an agent.</p>}
      {confirm && <SettingsSaveProofModal open mode="verify-save" gate={confirm}
        title={label} detail={names + " · Project notes · " + folder + (enabled ? "" : "\nChecking team availability…")}
        confirmLabel={label} pending={pending} submissionBlocked={!enabled} error={proofError}
        onCancel={() => setConfirm(undefined)} onConfirm={(proof) => void reopen(folder, proof)} />}
    </div>
  );
}
