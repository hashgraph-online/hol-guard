import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { harnessDisplayName, normalizeHarnessSlug } from "./approval-center-utils";
import { registerAgentNetworkAgent, type AgentNetworkAgent } from "./guard-api";
import { localName, type LocalApps } from "./network-app-checks";
import { isConnectableAppHarness } from "./apps/harness-setup-target";
import { SUPPORTED_APP_SLUGS } from "./apps/app-catalog";
import { CONNECTABLE_APPS } from "./context-assistance/connectable-apps";
import { ActionButton, Badge } from "./approval-center-primitives";
import { ContextAssistanceApiError } from "./context-assistance/api";
import { listContextAgentSessions, listContextWorkspaces, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { projectSessions, readProjectStatus } from "./network-project-sessions";
import type { ApprovedSuggestion } from "./context-assistance/notes-panel";

const ProjectSetup = lazy(() => import("./network-project-setup"));
const ProjectConnection = lazy(() => import("./network-project-setup").then(m => ({ default: m.ProjectConnection })));

export type LocalSelection = {
  cloudPicker?: boolean;
  startable?: string[];
  manageApp?: string;
  onManageOpened?: () => void;
  openConversation?: (team?: Pick<ContextWorkspaceScope, "app" | "scope_id">[]) => void;
  choose: (scope: ContextWorkspaceScope, note?: ApprovedSuggestion) => void; setup: () => void; refresh: () => void;
  roster?: AgentNetworkAgent[]; apps?: LocalApps; failed?: boolean;
};

type LocalAppReceipt = { app: string; name: string; id: string };
const cloudTeam = ["grok-bot", "muse-cloud", "codex"];
const localTeam = ["omp", "codex"];
function confirmsLocalApp(roster: AgentNetworkAgent[] | undefined, network: string, receipt: LocalAppReceipt) {
  return !!roster?.some(a => a.network_id === network && a.state === "local"
    && a.provider === receipt.app && a.agent_id === receipt.id);
}

export function LocalAgentProjects({ cloudPicker, startable, choose, setup, refresh, apps, roster, failed, network, device, detected, nativeSetup, localPair, openConversation, manageApp, onManageOpened }: LocalSelection & {
  network: string; device: string; detected?: string[]; nativeSetup?: boolean; localPair?: boolean;
}) {
  const [preferLocal, setPreferLocal] = useState<boolean>();
  // A focus refresh can see the new grants before setup finishes confirming them.
  const [savingTeam, setSavingTeam] = useState<string[]>();
  const [connecting, setConnecting] = useState<string>();
  const [connectionPending, setConnectionPending] = useState(false);
  // Keep only review references while the person connects a second app.
  const [recent, setRecent] = useState<{ scopeId: string; note: ApprovedSuggestion }>();
  const [ended, setEnded] = useState<{ app: string; folder: string }>();
  const [authorized, setAuthorized] = useState<Map<string,string>>(new Map());
  const [projects, setProjects] = useState<ContextWorkspaceScope[] | null>();
  const projectRead = useRef<AbortController | null>(null);
  const [checking, setChecking] = useState(true);
  const [expanded, setExpanded] = useState(false);
  const added = useRef("");
  const [pending, setPending] = useState("");
  const [receipt, setReceipt] = useState<{ app: string; name: string; id?: string }>();
  const [confirming, setConfirming] = useState<ReadonlyMap<string, LocalAppReceipt>>(() => new Map());
  // A focus refresh may happen while the user is approving a project.
  const lastReady = useRef<AgentNetworkAgent[]>([]);
  useEffect(() => { if (roster) lastReady.current = roster; }, [roster]);
  const attached = new Set((roster ?? lastReady.current)
    .filter(a => a.network_id === network && a.state === "local").map(a => a.provider));
  const localOnly = savingTeam ? savingTeam === localTeam :
    localPair && (preferLocal ?? (attached.has("omp") && !attached.has("grok-bot") && !attached.has("muse-cloud")));
  const starterApps = localOnly ? localTeam : cloudTeam;
  const starterNames = localOnly ? "Oh My Pi and Codex" : "Grok Bot, Muse and Codex";
  const missing = starterApps.filter(app => !attached.has(app));
  const addLabel = localOnly ? "Add both apps" : "Add all three";
  const nextLabel = missing.length === 1 ? "Add " + localName(missing[0], harnessDisplayName(missing[0])) + " to this team" : addLabel;
  const confirmed = receipt?.id ? confirmsLocalApp(roster, network, { ...receipt, id: receipt.id }) : false;
  const waiting = [...confirming.values()].filter(saved => !confirmsLocalApp(roster, network, saved));
  useEffect(() => {
    if (!roster) return;
    setConfirming(current => {
      const found = [...current.values()].filter(saved => confirmsLocalApp(roster, network, saved));
      if (!found.length) return current;
      const next = new Map(current);
      found.forEach(saved => next.delete(saved.app));
      return next;
    });
  }, [network, roster]);
  // Keep the first shortcuts stable while discovery catches up.
  const shortcuts = new Set([...SUPPORTED_APP_SLUGS.slice(0, 2), ...apps?.map(a => a.harness) ?? [],
    ...detected ?? [], ...projects?.map(p => p.app) ?? []].map(normalizeHarnessSlug).filter(isConnectableAppHarness));
  const others = CONNECTABLE_APPS.filter(app => isConnectableAppHarness(app) && !shortcuts.has(app) && !attached.has(app));
  const choices = new Set([...attached, ...(nativeSetup ? ["grok-bot", "muse-cloud"] : []), ...shortcuts, ...(expanded ? others : [])]);
  const localConnectors = cloudPicker && nativeSetup;
  if (localConnectors && !expanded) {
    for (const app of ["grok-bot", "muse-cloud"]) if (!attached.has(app)) choices.delete(app);
  }
  async function add(apps: string[]) {
    if (pending || !roster || apps.some(app=>confirming.has(app))) return;
    added.current = "";
    setPending(apps.length===1 ? apps[0] : "team");
    setReceipt(undefined);
    try {
      for (const app of apps) {
        const name=localName(app,harnessDisplayName(app));
        try {
          const result = await registerAgentNetworkAgent({ network_id: network, device_ref: device, local_app: app });
          if (result.state !== "local" || result.network_id !== network || !result.agent_id) throw new Error();
          if (apps.length===1) added.current = app;
          const saved = { app, name, id: result.agent_id };
          setConfirming(current => new Map(current).set(app, saved));
          if (apps.length===1) setReceipt(saved);
        } catch {
          setReceipt({ app, name });
          break;
        }
      }
    } finally {
      refresh();
      setPending("");
    }
  }
  const loadProjects = useCallback(() => {
    projectRead.current?.abort();
    const controller = new AbortController();
    projectRead.current = controller;
    setChecking(true);
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12_000)]);
    void readProjectStatus(listContextWorkspaces, signal).then(scopes => {
      if (controller.signal.aborted) return;
      const eligible = scopes.filter(scope =>
        scope.app !== "dashboard" && !scope.revoked && scope.network_context_admission === true);
      setProjects(eligible);
      setConnecting(id => eligible.some(scope => scope.scope_id === id) ? id : undefined);
    }).catch(error => {
      if (controller.signal.aborted) return;
      // A new installation has no running context service yet. Allow setup
      // without treating an unknown failure as an empty project list.
      const off = error instanceof ContextAssistanceApiError && error.code === "native_context_assistance_disabled";
      setConnecting(undefined);
      setProjects(off ? [] : null);
    })
      .finally(() => { if (!controller.signal.aborted) setChecking(false); });
  }, []);
  useEffect(() => {
    loadProjects();
    window.addEventListener("focus", loadProjects);
    return () => {
      window.removeEventListener("focus", loadProjects);
      projectRead.current?.abort();
    };
  }, [loadProjects]);
  useEffect(() => {
    if (!manageApp || !projects || checking || !roster) return;
    const matches = projects.filter(s => (normalizeHarnessSlug(s.app) ?? s.app) === manageApp);
    if (matches.length === 1) setConnecting(matches[0].scope_id);
    onManageOpened?.();
  }, [manageApp, projects, checking, roster, onManageOpened]);
  const foldersInUse = new Set(projects?.filter(p => attached.has(normalizeHarnessSlug(p.app) ?? p.app)).map(p => p.workspace));
  const projectBusy = !roster || checking || connectionPending;
  const hasProjects = foldersInUse.size > 0;
  useEffect(() => {
    // While open, the connection panel owns the session refresh.
    if (!hasProjects || connecting) return;
    const controller = new AbortController();
    let timer: number | undefined;
    let revision = 0;
    async function check() {
      const request = ++revision;
      const started = Date.now();
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12_000)]);
      const sessions = await listContextAgentSessions(signal).catch(() => []);
      if (controller.signal.aborted || request !== revision) return;
      const {ids,next}=projectSessions(sessions,started);
      setAuthorized(ids);
      timer = window.setTimeout(() => { if (!document.hidden) void check(); }, next);
    }
    function resume() {
      if (document.hidden) return;
      window.clearTimeout(timer);
      void check();
    }
    document.addEventListener("visibilitychange", resume);
    void check();
    return () => {
      document.removeEventListener("visibilitychange", resume);
      controller.abort();
      window.clearTimeout(timer);
      setAuthorized(new Map());
    };
  }, [hasProjects, connecting, projects]);
  const canAsk = (p: ContextWorkspaceScope) =>
    attached.has(p.app) && !p.revoked && p.network_context_admission && p.sharing?.notes.propose &&
    (Boolean(authorized.get(p.scope_id)) || startable?.includes(p.app) ||
      (nativeSetup && (p.app === "grok-bot" || p.app === "muse-cloud")));
  const ready = (team: string[]) => projects?.some(project => team.every(app =>
    attached.has(app) && projects.some(scope => scope.workspace === project.workspace &&
      scope.app === app && !scope.revoked && scope.network_context_admission && scope.sharing?.notes.propose)));
  return <section aria-label="Local agent projects" className="space-y-3 rounded-xl bg-surface-1 p-4 text-sm sm:p-5 text-brand-dark">
    <div className="flex flex-wrap items-center justify-between gap-x-3">
      <h3 data-local-agent-title tabIndex={-1} className="text-lg font-semibold">{cloudPicker ? "On this computer" : "Choose your agents"}</h3>
      {(others.length > 0 || localConnectors) && <button type="button" aria-expanded={expanded} className="min-h-11 font-medium text-blue-700 underline"
        onClick={() => setExpanded(value => !value)}>{expanded ? "Show fewer apps" : "Show all apps"}</button>}
    </div>
    {openConversation && projects?.some(canAsk) &&
      <ActionButton onClick={() => openConversation()}>Back to conversation</ActionButton>}
    <div hidden={localConnectors && !expanded && !savingTeam && !localOnly && !attached.has("grok-bot") && !attached.has("muse-cloud")} className="space-y-2 empty:hidden">
    {nativeSetup && (savingTeam || (projects && !ready(starterApps))) && <div className="space-y-2 rounded-lg bg-white p-4">
      <h4 className="font-semibold">{starterNames}</h4>
      <p>Choose a project once. Each agent gets its own memory on this device. {localOnly
        ? "Guard will start both apps when you send."
        : "This adds local connectors for Grok Bot and Muse. It won’t connect your cloud accounts."}</p>
      {savingTeam || starterApps.every(app=>attached.has(app)) ?
        <Suspense fallback={<p>Opening setup…</p>}>
          <ProjectSetup key={JSON.stringify([network, device, starterApps])} app={starterApps[0]} name={starterNames} settings={setup}
            team={{network, device, apps:starterApps, onSaving: active => setSavingTeam(active ? starterApps : undefined)}} refreshing={projectBusy}
            ready={(_, team) => {
              setReceipt(undefined);
              if (openConversation) openConversation(team?.map(({ app, scope_id }) => ({ app, scope_id })));
              else loadProjects();
            }}/>
        </Suspense> :
        <ActionButton disabled={!roster || checking || !!pending || !!waiting.length}
          onClick={()=>void add(missing)}>
          {pending ? "Adding…" : nextLabel}
        </ActionButton>}
    </div>}
    {nativeSetup && !savingTeam && projects && localPair && !localOnly && !ready(localTeam) && (
      <ActionButton variant="outline" disabled={!roster || checking || !!pending || !!waiting.length}
        onClick={() => {
          setPreferLocal(true);
          const remaining = localTeam.filter(app => !attached.has(app));
          if (remaining.length) void add(remaining);
        }}>
        {attached.size ? "Use Oh My Pi and Codex" : "Add Oh My Pi and Codex instead"}
      </ActionButton>
    )}
    {nativeSetup && !savingTeam && projects && localOnly && !ready(cloudTeam) && <ActionButton variant="quiet" disabled={!!pending || !!waiting.length}
      onClick={() => { setExpanded(true); setPreferLocal(false); }}>Use Grok Bot, Muse and Codex</ActionButton>}
    </div>
    <p>Add an app even if it’s closed. You choose what to share next.</p>
    {failed ? <div role="status">
      Guard couldn’t load your apps. <ActionButton type="button" variant="outline" onClick={refresh}>Retry app list</ActionButton>
    </div> : !roster && <p role="status">Waiting for the app list before you can add an app.</p>}
    {waiting.length > 0 && <div>
      <p role="status">Waiting for the app list to confirm {waiting.map(saved => saved.name).join(", ")}.</p>
      {roster && !failed && <ActionButton type="button" variant="outline" onClick={refresh}>Retry app list</ActionButton>}
    </div>}
    <p role="status" className="empty:sr-only">{receipt && roster && (confirmed || !receipt.id) && (confirmed
      ? receipt.name + " added on this device. No files were shared."
      : attached.has(receipt.app) ? receipt.name + " is already on your app list."
      : "Couldn’t confirm the change. Check the app list before trying again.")}</p>
    <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
    {[...choices].map(app => {
      const name = localName(app, harnessDisplayName(app));
      if (!attached.has(app)) return <button key={app} type="button" aria-label={"Add " + name}
        disabled={!roster || !!pending || confirming.has(app)} onClick={() => void add([app])}
        className="flex min-h-12 items-center justify-between gap-2 rounded-lg border border-brand-dark/20 bg-white px-4 py-2 text-left font-semibold hover:border-brand-blue focus-visible:outline-2 focus-visible:outline-blue-700 disabled:opacity-60">
        <span>{name}<small className="block font-normal text-slate-600">{app === "grok-bot" || app === "muse-cloud" ? "Cloud · via this device" : "On this device"}</small></span>
        <span className="font-medium text-blue-700">{pending === app ? "Adding…" : confirming.has(app) ? "Confirming…" : "+ Add"}</span>
      </button>;
      const folders = projects?.filter(p => (normalizeHarnessSlug(p.app) ?? p.app) === app);
      const available = [...foldersInUse].filter(path => !folders?.some(s => s.workspace === path));
      const selected = projects?.find(s => s.scope_id === connecting)?.workspace;
      const previousFolder = ended?.app === app && !folders?.some(s => s.workspace === ended.folder) ? ended.folder : undefined;
      return <div key={app} role="group" aria-label={name} className="col-span-full min-w-0 rounded-lg border border-brand-dark/10 bg-white px-4 py-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="font-semibold" data-local-app={app} tabIndex={-1} ref={node => {
            if (node && added.current === app) {
              added.current = "";
              if (document.activeElement === document.body) node.focus();
            }
          }}>{name}</h4>
          {roster ? <Badge>Saved on this device</Badge> : !failed && <span>Waiting for app list…</span>}
        </div>
        {!!folders?.length && <>
          {folders.map(scope => {
            const open = connecting === scope.scope_id;
            return <div key={scope.scope_id} className="mt-3 space-y-2">
              {!open && <p className="break-all">{scope.workspace}</p>}
              {openConversation && canAsk(scope) &&
                <ActionButton disabled={projectBusy}
                  onClick={() => openConversation([{ app: scope.app, scope_id: scope.scope_id }])}>
                  Ask {name}{folders.length > 1 && <span className="sr-only"> in {scope.workspace}</span>}
                </ActionButton>}
              <ActionButton type="button" variant="outline" disabled={projectBusy} aria-expanded={open}
                onClick={() => setConnecting(open ? undefined : scope.scope_id)}>
                {open ? "Hide connection" : authorized.has(scope.scope_id)
                  ? <>Manage access for {name}{folders.length > 1 && <span className="sr-only"> in {scope.workspace}</span>}</>
                  : <>Connect {name}{folders.length === 1 ? " to a project" : <span className="sr-only"> to {scope.workspace}</span>}</>}
              </ActionButton>
              {open && <Suspense fallback={<p role="status">Opening connection…</p>}>
                <ProjectConnection key={scope.policy_revision} scope={scope} name={name} settings={setup} checking={checking || !roster} reload={loadProjects} draft={choose}
                  onConnecting={setConnectionPending} nativeSetup={nativeSetup} approved={recent?.scopeId === scope.scope_id ? recent.note : undefined}
                  onApproved={note => setRecent({ scopeId: scope.scope_id, note })}
                  network={network} device={device}
                  removed={() => { setEnded({ app, folder: scope.workspace }); loadProjects(); }} />
              </Suspense>}
              {open && connectionPending && <p>Finish connecting or stop the connection before switching folders.</p>}
              <button type="button" disabled={!roster || checking} className="block min-h-11 break-all text-left font-medium text-blue-700 underline"
                onClick={() => choose(scope)}>Review notes for <bdi>{scope.workspace}</bdi></button>
            </div>;
          })}
        </>}
        {projects && <Suspense fallback={<p role="status">Loading project setup…</p>}>
            <ProjectSetup key={network + device + app + folders?.length} app={app} name={name} settings={setup} refreshing={projectBusy}
              additional={!!folders?.length && !previousFolder} onExpand={() => setConnecting(undefined)}
              previousFolder={previousFolder}
              suggestedFolder={selected && available.includes(selected) ? selected : available.length === 1 ? available[0] : undefined}
              ready={scope => {
                setEnded(undefined);
                projectRead.current?.abort();
                setChecking(false);
                if (!connectionPending) setConnecting(scope.scope_id);
                setProjects(previous => [...(previous ?? []).filter(s => s.scope_id !== scope.scope_id), scope]);
              }} />
          </Suspense>}
      </div>;
    })}
    </div>
    {attached.size > 0 && projects == null && (checking ? <p role="status">Checking projects…</p>
      : <div className="flex flex-wrap items-center gap-2">
        <p role="status">Guard couldn’t check your projects.</p>
        <ActionButton variant="outline" onClick={loadProjects}>Retry project list</ActionButton>
        <ActionButton variant="quiet" onClick={setup}>Open CIGAR settings</ActionButton>
      </div>)}
  </section>;
}
