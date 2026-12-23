import { lazy, Suspense, useCallback, useEffect, useId, useRef, useState } from "react";
import { harnessDisplayName, normalizeHarnessSlug } from "./approval-center-utils";
import { registerAgentNetworkAgent, type AgentNetworkAgent } from "./guard-api";
import { localName, type LocalApps } from "./network-app-checks";
import { isConnectableAppHarness } from "./apps/harness-setup-target";
import { SUPPORTED_APP_SLUGS } from "./apps/app-catalog";
import { CONNECTABLE_APPS } from "./context-assistance/connectable-apps";
import { ActionButton, Badge } from "./approval-center-primitives";
import { ContextAssistanceApiError } from "./context-assistance/api";
import { listContextAgentSessions, listContextWorkspaces, requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { fetchSettings, previewAgentNetworkContext, updateAgentNetworkContextProposal, type AgentNetworkContextProposal, type AgentNetworkContextRecipient, type AgentNetworkPendingContextSend } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";
import { NetworkContextComposer, sameProject } from "./network-context-composer";
import type { ApprovedSuggestion } from "./context-assistance/notes-panel";
import type { NetworkWorkPreview } from "./guard-api";

function currentWork(proposal: AgentNetworkContextProposal, work?: NetworkWorkPreview): work is NetworkWorkPreview {
  return !!work && work.network_id === proposal.verified_source?.network_id
    && work.sender_key_id === proposal.verified_source.sender_key_id
    && work.source_digest === proposal.package.source_digest
    && (work.mode === "plan" || work.mode === "run")
    && Number.isSafeInteger(work.budget_units) && work.budget_units > 0
    && /^[a-f0-9]{64}$/.test(work.capability_pack_digest)
    && Date.parse(work.deadline_at) > Date.now()
    && Date.parse(work.deadline_at) <= Date.parse(proposal.package.expires_at);
}

type Action = "admitted" | "rejected" | "reported";
const reviewLabels = { quarantined: "Needs review", admitted: "Added", rejected: "Rejected", reported: "Reported" };
type Review = { packageId: string; digest: string; sender: string; epoch?: number | null };

function projectLabel(scope: ContextWorkspaceScope) {
  const app = scope.app === "dashboard" ? "Project prompts" : localName(normalizeHarnessSlug(scope.app) ?? scope.app, harnessDisplayName(scope.app));
  return (app === "Unknown app" ? scope.app : app) + " · " + scope.workspace;
}

function matchesSource(review: Review, proposal?: AgentNetworkContextProposal) {
  const source = proposal?.verified_source;
  return !!source && review.digest === source.ciphertext_digest && review.sender === source.sender_key_id;
}

function isReviewable(proposal?: AgentNetworkContextProposal): boolean {
  return proposal?.state === "quarantined"
    && !!proposal.verified_source
    && Date.parse(proposal.package.expires_at) > Date.now();
}

export type { ContextWorkspaceScope };

const ProjectSetup = lazy(() => import("./network-project-setup"));
const ProjectConnection = lazy(() => import("./network-project-setup").then(m => ({ default: m.ProjectConnection })));

export type LocalSelection = {
  choose: (scope: ContextWorkspaceScope, note?: ApprovedSuggestion) => void; setup: () => void; refresh: () => void;
  roster?: AgentNetworkAgent[]; apps?: LocalApps; failed?: boolean;
};

type LocalAppReceipt = { app: string; name: string; id: string };
function confirmsLocalApp(roster: AgentNetworkAgent[] | undefined, network: string, receipt: LocalAppReceipt) {
  return !!roster?.some(a => a.network_id === network && a.state === "local"
    && a.provider === receipt.app && a.agent_id === receipt.id);
}

export function LocalAgentProjects({ choose, setup, refresh, apps, roster, failed, network, device, detected, nativeSetup }: LocalSelection & {
  network: string; device: string; detected?: string[]; nativeSetup?: boolean;
}) {
  const [connecting, setConnecting] = useState<string>();
  // Keep only review references while the person connects a second app.
  const [recent, setRecent] = useState<{ scopeId: string; note: ApprovedSuggestion }>();
  const [ended, setEnded] = useState<{ app: string; folder: string }>();
  const [authorized, setAuthorized] = useState<Set<string>>(new Set());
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
  const choices = new Set([...attached, ...shortcuts, ...(expanded ? others : [])]);
  async function add(app: string, name: string) {
    if (pending || !roster || confirming.has(app)) return;
    added.current = "";
    setPending(app);
    setReceipt(undefined);
    try {
      const result = await registerAgentNetworkAgent({ network_id: network, device_ref: device, local_app: app });
      if (result.state !== "local" || result.network_id !== network || !result.agent_id) throw new Error();
      added.current = app;
      const saved = { app, name, id: result.agent_id };
      setConfirming(current => new Map(current).set(app, saved));
      setReceipt(saved);
    } catch {
      setReceipt({ app, name });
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
    void listContextWorkspaces(signal).then(scopes => {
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
  const foldersInUse = new Set(projects?.filter(p => attached.has(normalizeHarnessSlug(p.app) ?? p.app)).map(p => p.workspace));
  const hasProjects = foldersInUse.size > 0;
  useEffect(() => {
    // While open, the connection panel owns the session refresh.
    if (!hasProjects || connecting) return;
    const controller = new AbortController();
    let timer: number | undefined;
    async function check() {
      const started = Date.now();
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12_000)]);
      const sessions = await listContextAgentSessions(signal).catch(() => []);
      if (controller.signal.aborted) return;
      const ids = new Set<string>();
      let next = 30_000;
      for (const session of sessions) {
        const remaining = session.expires_in_seconds * 1000 - (Date.now() - started);
        if (session.phase !== "authorized" || !session.scope_id || remaining <= 0 ||
            !projects?.some(p => p.scope_id === session.scope_id)) continue;
        ids.add(session.scope_id);
        next = Math.min(next, remaining);
      }
      setAuthorized(ids);
      if (ids.size) timer = window.setTimeout(() => { if (!document.hidden) void check(); }, next);
    }
    void check();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
      setAuthorized(new Set());
    };
  }, [hasProjects, connecting, projects]);
  return <section aria-label="Local agent projects" className="mb-4 space-y-3 rounded-2xl border border-blue-100 bg-blue-50 p-5 text-sm text-brand-dark">
    <div className="flex flex-wrap items-center justify-between gap-x-3">
      <h3 data-local-agent-title tabIndex={-1} className="text-lg font-semibold">Use an app on this device</h3>
      {others.length > 0 && <button type="button" aria-expanded={expanded} className="min-h-11 font-medium text-blue-700 underline"
        onClick={() => setExpanded(value => !value)}>{expanded ? "Show fewer apps" : "Show all apps"}</button>}
    </div>
    <p>Choose an app, even if it’s closed. Adding it here won’t install it, start it or share files.</p>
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
        disabled={!roster || !!pending || confirming.has(app)} onClick={() => void add(app, name)}
        className="flex min-h-12 items-center justify-between gap-2 rounded-xl border border-blue-200 bg-white px-4 py-2 text-left font-semibold hover:border-blue-500 focus-visible:outline-2 focus-visible:outline-blue-700 disabled:opacity-60">
        {name}<span className="font-medium text-blue-700">{pending === app ? "Adding…" : confirming.has(app) ? "Confirming…" : "+ Add"}</span>
      </button>;
      const folders = projects?.filter(p => normalizeHarnessSlug(p.app) === app);
      const available = [...foldersInUse].filter(path => !folders?.some(s => s.workspace === path));
      const selected = projects?.find(s => s.scope_id === connecting)?.workspace;
      const previousFolder = ended?.app === app && !folders?.some(s => s.workspace === ended.folder) ? ended.folder : undefined;
      return <div key={app} className="col-span-full min-w-0 rounded-xl border border-blue-100 bg-white px-4 py-2">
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
            const open = connecting === scope.scope_id && !!roster;
            return <div key={scope.scope_id} className="mt-3 space-y-2">
              {!open && <p className="break-all">{scope.workspace}</p>}
              <ActionButton type="button" variant="outline" disabled={!roster || checking} aria-expanded={open}
                onClick={() => setConnecting(open ? undefined : scope.scope_id)}>
                {open ? "Hide connection" : authorized.has(scope.scope_id)
                  ? <>Manage access for {name}{folders.length > 1 && <span className="sr-only"> in {scope.workspace}</span>}</>
                  : <>Connect {name}{folders.length === 1 ? " to a project" : <span className="sr-only"> to {scope.workspace}</span>}</>}
              </ActionButton>
              {open && <Suspense fallback={<p role="status">Opening connection…</p>}>
                <ProjectConnection key={scope.policy_revision} scope={scope} name={name} settings={setup} checking={checking} reload={loadProjects} draft={choose}
                  nativeSetup={nativeSetup} approved={recent?.scopeId === scope.scope_id ? recent.note : undefined}
                  onApproved={note => setRecent({ scopeId: scope.scope_id, note })}
                  network={network} device={device} peers={foldersInUse.has(scope.workspace) ? (projects ?? []).filter(p =>
                    p.workspace === scope.workspace && p.app !== scope.app && attached.has(p.app) && p.sharing?.notes.read) : []}
                  removed={() => { setEnded({ app, folder: scope.workspace }); loadProjects(); }} />
              </Suspense>}
              <button type="button" disabled={!roster || checking} className="block min-h-11 break-all text-left font-medium text-blue-700 underline"
                onClick={() => choose(scope)}>Review notes for <bdi>{scope.workspace}</bdi></button>
            </div>;
          })}
        </>}
        {projects && <Suspense fallback={<p role="status">Loading project setup…</p>}>
            <ProjectSetup key={network + device + app + folders?.length} app={app} name={name} settings={setup} refreshing={!roster || checking}
              additional={!!folders?.length && !previousFolder}
              previousFolder={previousFolder}
              suggestedFolder={selected && available.includes(selected) ? selected : available.length === 1 ? available[0] : undefined}
              ready={scope => {
                setEnded(undefined);
                projectRead.current?.abort();
                setChecking(false);
                setConnecting(scope.scope_id);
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

export function NetworkContextPanel({ initialProject, suggestion, setup, proposals, networkId, epoch, rekeyRequired, recipients, pendingSends, onOutboxChange, onUpdate, onRefresh }: {
  suggestion?: ApprovedSuggestion;
  setup: () => void;
  initialProject?: ContextWorkspaceScope;
  epoch?: number | null;
  rekeyRequired?: boolean;
  proposals: AgentNetworkContextProposal[];
  networkId: string;
  recipients: AgentNetworkContextRecipient[];
  pendingSends?: AgentNetworkPendingContextSend[];
  onOutboxChange: () => void;
  onUpdate: (id: string, state: Action, digest?: string) => void;
  onRefresh: () => void;
}) {
  const [workspaces, setWorkspaces] = useState<ContextWorkspaceScope[]>([]);
  const [selected, setSelected] = useState(initialProject);
  const [busy, setBusy] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<Review & { project: ContextWorkspaceScope } | null>(null);
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [projectStatus, setProjectStatus] = useState<"loading" | "ready" | "unavailable">("loading");
  const [loadedPreview, setPreview] = useState<Review & { networkId: string; documents: { id: string; text: string }[]; work?: NetworkWorkPreview; profile?: { name: string; profile_tag: string } | null } | null>(null);
  const preview = epoch != null && loadedPreview?.epoch === epoch ? loadedPreview : null;
  useEffect(() => {
    if (loadedPreview && !preview) {
      setPreview(null);
      setError(loadedPreview.work ? "Cluster keys changed. Review the request again before adding it to Work."
        : "Cluster keys changed. Preview the note again to check access.");
    }
  }, [loadedPreview, preview]);
  const previewRequest = useRef<AbortController | null>(null);
  const projectsRequest = useRef<AbortController | null>(null);
  const selectId = useId();
  const projectPicker = useRef<HTMLSelectElement>(null);
  const reply = useRef<((target: AgentNetworkContextRecipient) => boolean) | null>(null);
  const restorePicker = useRef(false);
  const hasRecipients = recipients.length > 0;
  const scopes = workspaces.filter((scope) => scope.network_context_admission === true);
  const visible = proposals.filter((proposal) => !proposal.verified_source || proposal.verified_source.network_id === networkId);
  const hasQuarantine = visible.some(isReviewable);
  const onlyWork = hasQuarantine && visible.every(item =>
    !isReviewable(item) || item.package.disclosure_class === "work-request-v1");
  const workProjects = scopes.filter(scope => scope.app === "dashboard");
  const destinations = onlyWork ? workProjects : scopes;
  const chosen = destinations.find(scope => sameProject(scope, selected));
  const previewProposal = visible.find((proposal) => proposal.package.package_id === preview?.packageId);
  const confirmProposal = visible.find((proposal) => proposal.package.package_id === confirm?.packageId);
  const confirmProject = scopes.find((scope) => sameProject(scope, confirm?.project));
  const confirmingWork = confirmProposal?.package.disclosure_class === "work-request-v1";

  const reviewed = useCallback((proposal: AgentNetworkContextProposal) => {
    if (!preview || preview.networkId !== networkId || preview.packageId !== proposal.package.package_id ||
        !proposal.contains_local_evidence || !isReviewable(proposal) || !matchesSource(preview, proposal)) return false;
    return proposal.package.disclosure_class === "work-request-v1"
      ? currentWork(proposal, preview.work)
      : !preview.work;
  }, [preview, networkId]);

  const confirmationCurrent = useCallback(() => {
    return !!confirmProposal && reviewed(confirmProposal) && !!confirmProject
      && (confirmProposal.package.disclosure_class !== "work-request-v1" || confirmProject.app === "dashboard")
      && !!confirm && confirm.epoch === epoch && matchesSource(confirm, confirmProposal)
      && (!confirmProposal.cigar_scope_id || confirmProposal.cigar_scope_id === confirmProject.network_context_workspace_id);
  }, [confirmProposal, confirmProject, reviewed, confirm, epoch]);

  useEffect(() => () => previewRequest.current?.abort(), [networkId]);

  useEffect(() => {
    if (confirm || !restorePicker.current) return;
    restorePicker.current = false;
    projectPicker.current?.focus();
  }, [confirm]);

  useEffect(() => {
    if (!preview && !confirm) return;
    function checkReview() {
      if (preview && (!previewProposal || !reviewed(previewProposal))) {
        previewRequest.current?.abort();
        setPreview(null);
      }
      if (confirm && !confirmationCurrent()) {
        restorePicker.current = !confirmProject;
        setConfirm(null);
        setError(confirm.epoch !== epoch ? "Cluster keys changed. Review the package again before admitting."
          : "This package or project changed. Review it again before admitting.");
      }
    }
    checkReview();
    const deadlines = [previewProposal, confirmProposal].flatMap((proposal) => {
      const expires = Date.parse(proposal?.package.expires_at ?? "");
      return expires > Date.now() ? [expires] : [];
    });
    if (preview?.work && Date.parse(preview.work.deadline_at) > Date.now()) deadlines.push(Date.parse(preview.work.deadline_at));
    const timer = deadlines.length > 0
      ? window.setTimeout(checkReview, Math.min(2_147_483_647, Math.min(...deadlines) - Date.now()))
      : null;
    document.addEventListener("visibilitychange", checkReview);
    return () => {
      if (timer !== null) window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", checkReview);
    };
  }, [preview, confirm, previewProposal, confirmProposal, confirmProject, confirmationCurrent, reviewed, epoch]);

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
      setSelected((prior) => activeScopes.find((scope) => sameProject(scope, prior)));
      setGate(settings.settings.approval_gate ?? null);
      setProjectStatus("ready");
    }).catch(() => {
      if (controller.signal.aborted) return;
      setWorkspaces([]);
      setSelected(undefined);
      setConfirm(null);
      setProjectStatus("unavailable");
    });
  }, []);

  useEffect(() => {
    if (!hasQuarantine && !hasRecipients && !initialProject) return;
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
  }, [hasQuarantine, hasRecipients, initialProject, refreshProjects]);

  async function admit(packageId: string, destination: string, digest: string, proof?: ContextProof) {
    setBusy(packageId);
    setError(null);
    try {
      const result = await requestContextWorkspace("workspace-grant", {
        action: "admit_network_context",
        scope_id: destination,
        package_id: packageId,
        ciphertext_digest: digest,
      }, proof);
      if (result.package_id !== packageId || result.state !== "admitted") {
        throw new Error("CIGAR did not confirm admission. Try again in the same project.");
      }
      onUpdate(packageId, "admitted", digest);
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

  async function dismiss(packageId: string, digest: string | undefined, action: "reject" | "report") {
    setBusy(packageId);
    setError(null);
    try {
      const result = await updateAgentNetworkContextProposal(packageId, action, digest);
      const expected = action === "reject" ? "rejected" : "reported";
      if (result.package_id !== packageId || result.state !== expected) throw new Error();
      onUpdate(packageId, expected, digest);
      setPreview(null);
    } catch {
      setError("Guard could not save the review. Refresh the Cluster and try again.");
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
        const proposal = visible.find(item => item.package.package_id === packageId);
        if (!result.ciphertext_digest || result.ciphertext_digest !== proposal?.verified_source?.ciphertext_digest) {
          setError("This package changed. Refresh the Cluster and review it again.");
          return;
        }
        if (proposal?.package.disclosure_class === "work-request-v1" && !currentWork(proposal, result.work)) {
          setError("This work request changed or expired. Refresh the Cluster to check it again.");
          return;
        }
        if (proposal.package.disclosure_class !== "work-request-v1" &&
            (result.work || !Array.isArray(result.documents) || !result.documents.length)) {
          setError("Guard couldn’t show this note. Refresh the Cluster and preview it again.");
          return;
        }
        setPreview({ networkId, epoch, packageId, sender: proposal.verified_source.sender_key_id,
          digest: result.ciphertext_digest, documents: result.documents, work: result.work, profile: result.sender });
      }
    } catch {
      if (!controller.signal.aborted) setError("This package is no longer available to preview.");
    } finally {
      if (previewRequest.current === controller) setBusy(null);
    }
  }

  const itemName = confirmingWork ? "request" : "note";
  let projectHint = "Set up a project in Agents to save shared notes here.";
  if (workspaces.some((scope) => scope.network_context_workspace_id)) {
    projectHint = "Update CIGAR and reopen the project to save shared notes.";
  }
  if (projectStatus === "loading") projectHint = "Checking for saved CIGAR projects…";
  if (projectStatus === "unavailable") projectHint = "Saved CIGAR projects are unavailable.";
  return <div className="mt-5 space-y-3">
    {initialProject && (!hasQuarantine || suggestion) && <p role="status" className="break-all text-sm">
      {projectStatus === "loading" ? "Checking project access…" : selected
        ? (suggestion ? "Opened from " : "Reviewing notes for ") + projectLabel(initialProject) : "Project access changed. Choose an available project in Agents."}
    </p>}
    <NetworkContextComposer replyRef={reply} epoch={epoch} rekeyRequired={rekeyRequired} networkId={networkId} recipients={recipients} pendingSends={pendingSends} onOutboxChange={onOutboxChange}
      workspaces={workspaces.filter((scope) => scope.app === "dashboard")} gate={gate}
      fromApp={initialProject && suggestion ? { scope: initialProject, suggestion } : undefined}
      setupProject={choose => projectStatus === "unavailable"
        ? <ActionButton variant="quiet" onClick={refreshProjects}>Retry project list</ActionButton>
        : <Suspense fallback={<p role="status">Loading project setup…</p>}>
          <ProjectSetup app="dashboard" name="Guard" settings={setup} refreshing={projectStatus !== "ready"}
            ready={scope => {
              projectsRequest.current?.abort();
              setProjectStatus("ready");
              setWorkspaces(previous => [...previous, scope]);
              choose(scope);
            }} />
        </Suspense>} />
    {visible.length === 0 && !suggestion && <p className="text-sm text-slate-500">Nothing has been shared with you here yet.</p>}
    {hasQuarantine && destinations.length > 0 && <div>
      <label htmlFor={selectId} className="block text-sm font-medium text-brand-dark">Save to project</label>
      <select ref={projectPicker} id={selectId} value={chosen?.scope_id ?? ""}
        onChange={(event) => setSelected(destinations.find(scope => scope.scope_id === event.target.value))}
        disabled={busy !== null || confirm !== null || projectStatus !== "ready"}
        className="mt-1 min-h-11 w-full max-w-lg rounded-lg border border-slate-300 bg-white px-3 text-sm text-brand-dark">
        <option value="">Choose a saved project</option>
        {destinations.map((scope) => <option key={scope.scope_id} value={scope.scope_id}>{projectLabel(scope)}</option>)}
      </select>
    </div>}
    {hasQuarantine && scopes.length === 0 && (!onlyWork || projectStatus !== "ready") && <div className="flex flex-wrap items-center gap-2">
      <p role="status" className="text-sm text-slate-600">{projectHint}</p>
      <ActionButton variant="quiet" onClick={refreshProjects} disabled={projectStatus === "loading"}>Refresh projects</ActionButton>
    </div>}
    {error ? <p role="alert" className="text-sm text-amber-800">{error}</p> : null}
    {visible.map((proposal) => {
      const id = proposal.package.package_id;
      const restoredScope = proposal.cigar_scope_id
        ? scopes.find((scope) => scope.network_context_workspace_id === proposal.cigar_scope_id)
        : null;
      const destination = proposal.cigar_scope_id ? restoredScope : chosen;
      const isWork = proposal.package.disclosure_class === "work-request-v1";
      const canAdmit = projectStatus === "ready" && !!destination && (!isWork || destination.app === "dashboard");
      const expired = Date.parse(proposal.package.expires_at) <= Date.now();
      const digest = proposal.verified_source?.ciphertext_digest;
      const sender = proposal.verified_source?.sender_key_id;
      const shown = !!preview && reviewed(proposal);
      const destinationDevice = shown && !isWork && recipients.find(r => r.key_id === sender);
      const work = isWork && shown ? preview.work : null;
      let previewLabel = "Preview note";
      let admissionLabel = "Add to project";
      if (isWork) {
        previewLabel = "Review request";
        admissionLabel = "Add to Work for review";
      }
      if (shown) previewLabel = "Hide preview";
      if (proposal.cigar_scope_id) admissionLabel = "Try adding again";
      let tone: "success" | "warning" | "info" = "info";
      if (proposal.state === "admitted") tone = "success";
      if (proposal.state === "quarantined") tone = "warning";
      return <div key={digest ?? id} className="rounded-xl border border-slate-200 p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="font-medium text-brand-dark">{isWork ? "Work request" : "Context note"}</p>
            {sender && <p className="mt-1 break-all text-sm font-medium text-brand-dark">From <bdi>{sender}</bdi></p>}
            {shown && preview.profile && <div className="mt-1 break-words text-sm">
              Sent as <bdi className="font-medium">{preview.profile.name}</bdi> · Name supplied by the sending device
              <details><summary>Profile at send time</summary><code className="break-all">{preview.profile.profile_tag}</code></details>
            </div>}
            {!isWork && <p className="mt-1 break-all text-sm text-slate-600">
              <bdi>{proposal.package.disclosure_class}</bdi> · revision {proposal.package.revision} · Package <bdi>{id}</bdi>
            </p>}
            {isWork && proposal.state === "admitted" && <p className="mt-1 text-sm">Open Work to check the request. Execution needs separate approval.</p>}
            {!sender && <p className="mt-1 text-sm text-slate-600">Locally staged · Sender unverified</p>}
            {restoredScope && proposal.state === "quarantined" && <p className="mt-1 text-sm text-slate-600">Bound project · {projectLabel(restoredScope)}</p>}
          </div>
          <Badge tone={tone}>
            {expired && proposal.state === "quarantined" ? "Expired" : reviewLabels[proposal.state]}
          </Badge>
        </div>
        {digest && sender && !expired && proposal.state === "quarantined" && !proposal.contains_local_evidence &&
          <p className="mt-2 text-sm">No preview is available on this device. Ask the sender for a new copy.</p>}
        {proposal.state === "quarantined" ? <div className="mt-3 flex flex-wrap gap-2">
          {proposal.contains_local_evidence && <ActionButton variant="quiet" disabled={busy !== null || expired}
            onClick={() => { if (shown) setPreview(null); else void showPreview(id); }}>
            {previewLabel}
          </ActionButton>}
          {digest && sender && <ActionButton disabled={busy !== null || !canAdmit || !shown}
            onClick={() => {
              if (!destination || !reviewed(proposal)) return;
              if (gate?.enabled) setConfirm({ packageId: id, project: destination, digest, sender, epoch });
              else void admit(id, destination.scope_id, digest);
            }}>{admissionLabel}</ActionButton>}
          <ActionButton variant="quiet" disabled={busy !== null} onClick={() => void dismiss(id, digest, "reject")}>
            {proposal.cigar_scope_id ? "Discard local review" : "Reject"}
          </ActionButton>
          <ActionButton variant="quiet" disabled={busy !== null} onClick={() => void dismiss(id, digest, "report")}>Report locally</ActionButton>
        </div> : null}
        {proposal.state === "quarantined" && proposal.cigar_scope_id && !restoredScope &&
          <p className="mt-2 text-sm text-slate-600">Reopen the original project to try again.</p>}
        {work && <div className="mt-3 space-y-2 rounded-lg bg-slate-50 p-3 text-sm">
          {!canAdmit && projectStatus === "ready" && !proposal.cigar_scope_id && (workProjects.length
            ? <p role="status">Choose a “Project prompts” folder above. Work can’t run from an app’s notes.</p>
            : <div>
              <p>Open the folder in CIGAR and select the matching capability file. Work needs a project separate from your app’s notes.</p>
              <ActionButton variant="outline" onClick={setup}>Open CIGAR settings</ActionButton>
            </div>)}
          <p className="font-medium">{work.mode === "plan" ? "Plan only" : "Run requested"} · Up to {work.budget_units.toLocaleString()} s</p>
          <p>Due <time dateTime={work.deadline_at}>{new Date(work.deadline_at).toLocaleString()}</time></p>
          <details><summary>Capability pack digest</summary><code className="break-all">{work.capability_pack_digest}</code></details>
          <p>Adding this request shares its details with the selected CIGAR project. No agent starts until you approve execution separately.</p>
        </div>}
        {shown && !isWork && <div className="mt-3 rounded-lg bg-slate-50 p-3">
          <p className="mb-2 text-sm font-medium">Shared note</p>
          {preview.documents.map((document) => <pre key={document.id} className="max-h-64 overflow-auto whitespace-pre-wrap break-words text-sm">{document.text}</pre>)}
          {destinationDevice && !rekeyRequired && <div className="mt-3 space-y-1">
            <ActionButton variant="quiet" disabled={busy !== null || confirm !== null} onClick={() => {
              if (!isReviewable(proposal)) return setPreview(null);
              setError(reply.current?.(destinationDevice) ? null : "Finish your current draft or delivery before replying.");
            }}>Reply to this device</ActionButton>
            <p className="text-sm text-slate-600">Start a blank note. Nothing is imported or sent.</p>
          </div>}
        </div>}
      </div>;
    })}
    <SettingsSaveProofModal open={confirm !== null} mode="verify-save" gate={gate} title="Confirm project access"
      detail={confirmProject && confirm ? `Add this ${itemName} from ${confirm.sender} to ${projectLabel(confirmProject)}. Agents with project access can use it while the sender remains in the Cluster and it hasn’t expired.` : "Check the project before you add this item."}
      confirmLabel={confirmingWork ? "Add to Work for review" : "Add to project"} pending={busy !== null || projectStatus !== "ready"} error={error}
      onCancel={() => { if (!busy) setConfirm(null); }}
      onConfirm={(proof) => {
        if (confirm && confirmationCurrent()) void admit(confirm.packageId, confirm.project.scope_id, confirm.digest, proof);
      }} />
  </div>;
}
