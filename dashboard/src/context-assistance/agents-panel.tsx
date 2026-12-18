import { useCallback, useEffect, useId, useRef, useState } from "react";
import { HiMiniArrowPath, HiMiniLink } from "react-icons/hi2";
import { Tag } from "../approval-center-primitives";
import { SelectMenu } from "../select-menu";
import { versionHeading, versionLead, versionPrimary, versionQuiet } from "./versions-view";
import type { GuardApprovalGatePublicConfig } from "../guard-types";
import { harnessDisplayName } from "../approval-center-utils";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "../settings-save-proof-modal";
import { ContextAssistanceApiError } from "./api";
import { authorizeContextAgentSession, grantContextWorkspace, listContextAgentSessions, listContextWorkspaces, revokeContextAgentSession,
  type ContextAgentSession, type ContextWorkspaceScope } from "./workspaces-api";

const empty = "rounded-2xl border border-dashed border-brand-dark/15 px-5 py-6 text-center text-sm text-brand-dark/70";
const label = "text-sm font-medium text-brand-dark";
/** Apps Guard protects. A connection does not say which app it is, so the person names it. */
export const CONNECTABLE_APPS = ["cursor", "codex", "claude-code", "copilot", "gemini", "opencode", "cline", "kimi", "hermes",
  "openclaw", "antigravity", "zcode", "devin", "grok", "muse", "qoder", "paseo", "pi", "omp"] as const;
const folderName = (path: string) => path.split(/[\\/]/).filter(Boolean).pop() ?? path;

type Choice = { workspace?: string; app?: string; read: boolean; propose: boolean };
type Review = { session: ContextAgentSession; app: string; workspace: string; saved?: ContextWorkspaceScope;
  files: string[]; read: boolean; propose: boolean };

function fileCount(files: string[]) {
  return files.length === 1 ? "1 project file" : `${files.length || "No"} project files`;
}

function accessSummary(review: Review) {
  let notes = "Shared notes are off.";
  if (review.propose) notes = "It can read approved notes and suggest new ones for review.";
  else if (review.read) notes = "It can read approved notes only.";
  return notes + (review.saved?.network_context_admission || review.saved?.network_context_workspace_id
    ? " Results may include reviewed Cluster context." : "");
}

function sameFiles(paths: string[], reviewed: string[]) {
  return paths.length === reviewed.length && paths.every((path, index) => path === reviewed[index]);
}

function accessChanged() {
  return new ContextAssistanceApiError("context_access_changed", "Project access changed. Refresh the page and review access again.");
}
type Props = {
  maxActiveWorkspaces?: number;
  managing: boolean;
  onRemove: (scopeId: string, keepProject: string) => void;
  onRefresh: () => void;
  ready: boolean; enabled: boolean; dirty: boolean; generation: string | null; scopes: ContextWorkspaceScope[];
  gate: GuardApprovalGatePublicConfig | null; sharingAllowed?: boolean;
  /** A project connected to one app for the first time becomes its own entry in the list. */
  onGranted?: (scope: ContextWorkspaceScope) => void;
};

/** The project's entry for one app, if it already has one. */
export function appScope(scopes: ContextWorkspaceScope[], workspace: string, app: string) {
  return scopes.find((scope) => !scope.revoked && scope.workspace === workspace && scope.app === app);
}

/** The files the person already picked for a project, so a connected app reads the same ones. */
export function pickedFiles(scopes: ContextWorkspaceScope[], workspace: string): string[] {
  const own = scopes.filter((scope) => !scope.revoked && scope.workspace === workspace);
  const picked = own.find((scope) => scope.app === "dashboard") ?? own[0];
  return picked ? picked.sources.map((source) => source.path) : [];
}

export function ContextAgentsPanel({ ready, enabled, dirty, generation, scopes, gate, sharingAllowed = false, onGranted,
  maxActiveWorkspaces, managing, onRemove, onRefresh }: Props) {
  const [sessions, setSessions] = useState<ContextAgentSession[]>([]);
  const [choices, setChoices] = useState<Record<string, Choice>>({});
  const [confirm, setConfirm] = useState<Review | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const revision = useRef(0);
  const request = useRef<AbortController | null>(null);
  const pending = useRef(false);
  const allowed = ready && enabled;
  const idBase = useId();
  const projects = [...new Set(scopes.filter((scope) => !scope.revoked).map((scope) => scope.workspace))];
  const projectOptions = projects.map((workspace) => ({ value: workspace, label: folderName(workspace), description: workspace }));
  const appOptions = CONNECTABLE_APPS.map((app) => ({ value: app, label: harnessDisplayName(app) }));
  const choice = (session: ContextAgentSession): Choice => choices[session.session_id] ?? { read: false, propose: false };
  const choose = (session: ContextAgentSession, change: Partial<Choice>) =>
    setChoices((values) => ({ ...values, [session.session_id]: { ...choice(session),
      ...(change.app || change.workspace ? { read: false, propose: false } : {}), ...change } }));

  function reviewFor(session: ContextAgentSession): Review | null {
    const { workspace, app, read, propose } = choice(session);
    if (!workspace || !app || !projects.includes(workspace)) return null;
    const saved = appScope(scopes, workspace, app);
    if (saved && !saved.sharing) return null;
    return { session, workspace, app, saved, files: saved?.sources.map((source) => source.path) ?? pickedFiles(scopes, workspace),
      read: saved?.sharing?.notes.read ?? (sharingAllowed && read),
      propose: saved?.sharing?.notes.propose ?? (sharingAllowed && read && propose) };
  }

  const refresh = useCallback(async () => {
    if (!allowed || pending.current) return;
    const id = ++revision.current;
    request.current?.abort();
    const controller = new AbortController(); request.current = controller;
    try {
      const values = await listContextAgentSessions(controller.signal);
      if (revision.current === id) { setSessions(values); setStatusError(null); }
    } catch {
      if (revision.current === id) { setSessions([]); setStatusError("Guard could not check for apps waiting to connect. Refresh to try again."); }
    }
  }, [allowed]);

  useEffect(() => {
    setSessions([]); setChoices({}); setConfirm(null); setError(null); setStatusError(null); setBusy(false);
    void refresh();
    const timer = allowed ? window.setInterval(() => { if (!document.hidden) void refresh(); }, 3_000) : null;
    return () => { revision.current += 1; request.current?.abort(); if (timer !== null) window.clearInterval(timer); };
  }, [allowed, generation, refresh]);

  async function perform(session: ContextAgentSession, review?: Review, credentials?: SettingsSaveProofCredentials) {
    if (pending.current) return;
    if (review && (dirty || !allowed)) return;
    pending.current = true;
    const id = ++revision.current;
    request.current?.abort();
    const controller = new AbortController(); request.current = controller;
    setBusy(true); setError(null);
    let granting = false;
    try {
      if (!review) await revokeContextAgentSession(session.session_id, controller.signal);
      else {
        const { workspace, app, saved, files, read, propose } = review;
        const latest = await listContextWorkspaces(controller.signal);
        let scope = appScope(latest, workspace, app);
        if (scope?.scope_id !== saved?.scope_id || scope?.policy_revision !== saved?.policy_revision
            || scope?.network_context_admission !== saved?.network_context_admission
            || scope?.network_context_workspace_id !== saved?.network_context_workspace_id
            || !latest.some((item) => !item.revoked && item.workspace === workspace)
            || !sameFiles(scope?.sources.map((source) => source.path) ?? pickedFiles(latest, workspace), files)) throw accessChanged();
        let proof = credentials;
        if (!scope) {
          granting = true;
          const grant = await grantContextWorkspace(workspace, files, credentials, controller.signal, app,
            sharingAllowed ? { read, propose } : undefined);
          granting = false;
          // Only the list response includes the Cluster permissions needed for the next pairing.
          scope = appScope(await listContextWorkspaces(controller.signal), workspace, app);
          if (!scope || scope.scope_id !== grant.scope_id || scope.policy_revision !== grant.policy_revision) throw accessChanged();
          onGranted?.(scope);
          // An authenticator code works once; Guard accepts the password again for the next step.
          proof = credentials?.currentPassword ? { currentPassword: credentials.currentPassword } : credentials;
        }
        if (scope.revoked || scope.app !== app || scope.workspace !== workspace || !sameFiles(scope.sources.map((source) => source.path), files)
            || scope.sharing?.notes.read !== read || scope.sharing.notes.propose !== propose) throw accessChanged();
        await authorizeContextAgentSession(session.session_id, scope.scope_id, proof, controller.signal);
      }
      if (revision.current === id) setConfirm(null);
    } catch (failure) {
      if (revision.current === id && granting && failure instanceof ContextAssistanceApiError && failure.code.endsWith("context_resource_limit")) {
        setConfirm(null);
        onRefresh();
      }
      if (revision.current === id) setError(failure instanceof ContextAssistanceApiError ? failure.message
        : "Guard did not confirm that change. Refresh, then try again.");
    } finally {
      pending.current = false;
      if (revision.current === id) { setBusy(false); void refresh(); }
    }
  }

  return <section aria-label="Connect another app" className="space-y-4">
    <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-2">
      <div><h3 className={versionHeading}>Connect another app</h3>
        <p className={versionLead}>Guard can’t identify an app by its connection. Connect only if you requested access and the code matches the one in your app.</p></div>
      {allowed ? <button className={versionQuiet} type="button" disabled={busy} onClick={() => { setError(null); void refresh(); }}><HiMiniArrowPath aria-hidden="true" className="size-4" />Check for apps</button> : null}
    </div>
    {!allowed ? <p className={empty}>Turn on CIGAR and let it read project files to connect other apps.</p> : <>
      <details className="text-sm text-brand-dark">
        <summary className="cursor-pointer py-3 font-semibold">How to get a connection code</summary>
        <ol className="list-decimal space-y-2 pl-5">
          <li>In the app’s MCP settings, add a local server (stdio). Set the command to <code className="select-all break-words">hol-guard</code> and the arguments to <code className="select-all break-words">mcp serve --stdio</code>. If there’s only one field, enter <code className="select-all break-words">hol-guard mcp serve --stdio</code>.</li>
          <li>Ask the app to call <code>get_context_status</code>. Keep that session open and choose <strong>Check for apps</strong> here.</li>
          <li>Match the code, then review the project and files. A terminal connection doesn’t connect a separate desktop app.</li>
        </ol>
      </details>
      {error || statusError ? <p role="alert" className="cigar-note">{error ?? statusError}</p> : null}
      {sessions.length === 0 ? <p className={empty}>No app is asking to connect right now.</p> : <ul className="space-y-3">{sessions.map((session) => {
        const current = choice(session);
        const review = reviewFor(session);
        // The native grant can reclaim temporary entries, so the count is advisory.
        const full = review && !review.saved && maxActiveWorkspaces !== undefined && scopes.length >= maxActiveWorkspaces;
        const connected = scopes.find((scope) => scope.scope_id === session.scope_id);
        return <li key={session.session_id}><section aria-label={`App connection ${session.session_id}`}
          className={"space-y-3 rounded-2xl border p-4 sm:p-5 " + (session.phase === "pending" ? "border-brand-blue/25 bg-brand-blue/[0.03]" : "border-brand-dark/10 bg-white")}>
          <div className="flex flex-wrap items-center gap-2">
            <span aria-hidden="true" className="flex size-9 items-center justify-center rounded-xl bg-brand-blue/10 text-brand-blue"><HiMiniLink className="size-4" /></span>
            <Tag tone={session.phase === "pending" ? "attention" : "green"}>{session.phase === "pending" ? "Asking to connect" : "Connected"}</Tag>
            <span className="text-xs text-brand-dark/60">ends in {Math.ceil(session.expires_in_seconds / 60)} minutes</span>
          </div>
          <p className="break-all text-sm text-brand-dark/75">Code: <span className="font-mono font-semibold text-brand-dark">{session.session_id}</span></p>
          {session.phase === "pending" ? <>
            {projects.length === 0 ? <p className="text-sm text-brand-dark/70">Add a project above first, then connect it here.</p> : <div className="grid gap-3 sm:grid-cols-2">
              <div><span id={`${idBase}-${session.session_id}-app`} className={label}>Which app is this?</span>
                <SelectMenu labelledBy={`${idBase}-${session.session_id}-app`} className="mt-1.5 w-full" disabled={busy || dirty} placeholder="Choose the app"
                  value={current.app ?? ""} options={appOptions} onChange={(app) => choose(session, { app })} /></div>
              <div><span id={`${idBase}-${session.session_id}-project`} className={label}>Which project?</span>
                <SelectMenu labelledBy={`${idBase}-${session.session_id}-project`} className="mt-1.5 w-full" disabled={busy || dirty} placeholder="Choose a project"
                  value={current.workspace ?? ""} options={projectOptions} onChange={(workspace) => choose(session, { workspace })} /></div>
            </div>}
            {review && (review.files.length ? <details className="text-sm text-brand-dark">
              <summary className="cursor-pointer py-3 font-semibold">{fileCount(review.files)}</summary>
              <ul className="max-h-44 space-y-1 overflow-y-auto rounded-xl bg-surface-1 p-3" aria-label="Files for this connection">
                {review.files.map(path => <li key={path}><bdi className="whitespace-pre-wrap break-all font-mono">{path}</bdi></li>)}
              </ul>
            </details> : <p className="text-sm text-brand-dark">No project files</p>)}
            {review?.saved && <p role="status" className="break-words rounded-xl bg-surface-1 px-3 py-3 text-sm text-brand-dark">
              Saved access for {harnessDisplayName(review.app)} in {review.workspace}. {accessSummary(review)}
            </p>}
            {current.app && current.workspace && !review && <p role="alert">Refresh the page to verify project access before connecting.</p>}
            {sharingAllowed && review && !review.saved && <div className="space-y-0.5 rounded-xl bg-surface-1/70 px-3 py-1.5 text-sm text-brand-dark/80">
              <label className="flex min-h-11 cursor-pointer items-center gap-3"><input type="checkbox" className="size-4 accent-brand-blue" checked={current.read} disabled={busy || dirty}
                onChange={(event) => choose(session, { read: event.target.checked, propose: event.target.checked && current.propose })} />Let it read shared notes you approved</label>
              <label className="flex min-h-11 cursor-pointer items-center gap-3"><input type="checkbox" className="size-4 accent-brand-blue" checked={current.propose} disabled={busy || dirty || !current.read}
                onChange={(event) => choose(session, { propose: event.target.checked })} />Let it suggest new notes for you to review</label>
            </div>}
            {full && <div key={JSON.stringify([review.workspace, review.app])} className="space-y-2 rounded-xl border border-brand-dark/10 bg-white p-3 text-sm">
              <p role="status">{maxActiveWorkspaces === 1 ? "Your only workspace slot is in use." : `All ${maxActiveWorkspaces} workspace slots are in use.`} A new app needs its own slot, even for the same folder.</p>
              <p>Guard can reuse temporary slots. If all entries are saved, remove one you no longer use or choose an app already connected to this project.</p>
              <ul className="divide-y divide-brand-dark/10">{scopes.map(scope => {
                const keep = !scope.revoked && scope.workspace === review.workspace
                  && !scopes.some(other => other !== scope && !other.revoked && other.workspace === review.workspace);
                const name = scope.app === "dashboard" ? "Project prompts" : harnessDisplayName(scope.app);
                return <li className="break-all py-2" key={scope.scope_id}>
                  <strong>{name}</strong> · {scope.workspace}
                  {keep ? <span className="block text-brand-dark/70">Keep this entry to share the project.</span> : <details>
                    <summary className="cursor-pointer py-2 font-semibold">Review removal<span className="sr-only"> of {name} for {scope.workspace}</span></summary>
                    <p>Remove this saved entry and stop access through it? Your files stay on this computer.</p>
                    <button className={versionQuiet + " text-red-700"} type="button" disabled={busy || dirty || managing}
                      onClick={() => onRemove(scope.scope_id, review.workspace)}>Remove this entry</button>
                  </details>}
                </li>;
              })}</ul>
              {maxActiveWorkspaces === 1 && <p>To keep this project and add another app, allow two active workspaces under Custom limits.</p>}
              <button type="button" className={versionQuiet} disabled={busy || managing} onClick={onRefresh}>Check available slots</button>
            </div>}
            <button className={versionPrimary} type="button" disabled={busy || managing || dirty || !review}
              onClick={() => { if (!review) return; if (gate?.enabled) setConfirm(review); else void perform(session, review); }}>Connect</button>
          </> : <p className="break-all text-sm text-brand-dark/75">{connected ? `${harnessDisplayName(connected.app)} · ${folderName(connected.workspace)}` : "This project is gone. Disconnect, then connect the app again."}</p>}
          <button className={versionQuiet + " text-red-700 hover:bg-red-50 hover:text-red-800"} type="button" disabled={busy} onClick={() => void perform(session)}>
            {session.phase === "pending" ? "Turn down" : "Disconnect"}</button>
        </section></li>;
      })}</ul>}
    </>}
    <SettingsSaveProofModal open={confirm !== null} mode="verify-save" gate={gate} title="Connect this app"
      detail={confirm ? `${harnessDisplayName(confirm.app)} (code ${confirm.session.session_id}) can ask CIGAR for context from ${confirm.workspace} for the next few minutes. ${fileCount(confirm.files)}. ${accessSummary(confirm)} This does not approve any command.` : ""}
      confirmLabel="Connect" pending={busy} error={error} onCancel={() => { if (!busy) setConfirm(null); }}
      onConfirm={(credentials) => { if (confirm) void perform(confirm.session, confirm, credentials); }} />
  </section>;
}
