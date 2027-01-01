import { Activity, lazy, Suspense, useCallback, useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore } from "react";
import type { GuardCloudUserProfile } from "./guard-types";
import { flushSync } from "react-dom";
import { AgentDestinationPage, AgentDestinations, agentDestinations, focusNetworkName, focusSetupError } from "./network-start";
import { FirstCluster, NetworkConnectApps } from "./network-connect-apps";
import { useClusterAgentPicker } from "./network-agent-picker-intent";
import { ClusterHistory } from "./network-history";
import { isDeviceRef, networkLabels, sectionCopy } from "./network-choice-labels";
import { NetworkAgentRecord } from "./network-agent-record";
import { ActionButton } from "./approval-center-primitives";
import { NetworkUnavailable } from "./network-unavailable";
import { acknowledgeAgentNetworkRecovery, createAgentNetwork, fetchAgentNetworkAgents, fetchAgentNetworkAudit, fetchAgentNetworkContextProposals, fetchAgentNetworkRecovery, fetchAgentNetworkStatus, registerAgentNetworkAgent, updateAgentNetworkAgent, type AgentNetworkAgent, type AgentNetworkAuditRecord, type AgentNetworkContextProposal, type AgentNetworkContextRecipient, type AgentNetworkLocalStatus, type AgentNetworkRecovery } from "./guard-api";
import { NetworkWorkPanel } from "./network-work-panel";
import { ConnectDevices, NetworkMessaging } from "./network-messaging";
import { NetworkContextPanel, type ContextWorkspaceScope } from "./network-context-panel";
import type { ApprovedSuggestion } from "./context-assistance/notes-panel";
import { DesktopAppHints, type LocalApps } from "./network-app-checks";
import { NetworkEnrollmentPanel } from "./network-enrollment";
import { InviteShortcut, reviewClusterRequest, NetworkJoinPanel } from "./network-pairing";
import { ClusterAccess, ClusterCreateForm, ClusterList, ClusterListSkeleton } from "./network-membership";
import { BackToClusters, ClusterHeader, ClusterNotices, ClusterTabs, type ClusterTab, ConnectHint, DeviceRemoved, StartActions } from "./network-page";
import { emptyAgentForm, ManualPairing } from "./network-manual-pairing";
import { keyStatus, NetworkDiagnostics } from "./network-diagnostics";
import { LinkedInboxes, NetworkSwarm } from "./network-swarm";
import { useNetworkDraft } from "./use-network-draft";
import { useFirstConnect } from "./network-first-connect";
import { NetworkProfiles, useEnrollmentScope } from "./network-profiles";

const OverviewConversation = lazy(() => import("./network-thread"));

// Only the mounted workspace handles a late save. Keep no membership or credentials here.
let notifyNetworkSaved: ((uncertainRoute?: string) => void) | undefined;
// Only the two setup paths can be marked. Acknowledge each via All Clusters.
const unconfirmedSetup = new Set<string>();
const setupListeners = new Set<() => void>();
function subscribeSetup(listener: () => void) {
  setupListeners.add(listener);
  return () => { setupListeners.delete(listener); };
}

const auditError = "Guard could not read local Cluster audit.";
function openCigarSettings() { window.open("/cigar?section=runtime", "_blank", "noopener,noreferrer"); }
export function NetworkWorkspace(props: { localApps?: LocalApps; onCheckApp?: (harness: string) => void; cloudWorkspace?: string | null; cloudProfile?: GuardCloudUserProfile | null; enrollmentAgent?: string; alphaEligible: boolean; enabled: boolean; route?: string; onNavigate: (path: string) => void }) {
  const enrollmentScope = useEnrollmentScope(props.cloudProfile, props.cloudWorkspace);
  const currentScope = useRef(enrollmentScope);
  const contextTab = useRef<HTMLButtonElement>(null);
  const accessTab = useRef<HTMLButtonElement>(null);
  const workspaceNode = useRef<HTMLDivElement | null>(null);
  function openContext(project?: ContextWorkspaceScope, suggestion?: ApprovedSuggestion, answer?: string) {
    showContext({ project, suggestion, answer });
  }
  function showContext(options: Pick<NonNullable<typeof section>, "project" | "suggestion" | "answer" | "request" | "ask" | "connect">) {
    setSection({ route, tab: "context", ...options, owner: enrollmentScope });
    refreshNetworkStatus();
    contextTab.current?.focus();
  }
  useLayoutEffect(() => { currentScope.current = enrollmentScope; }, [enrollmentScope]);
  const [status, setStatus] = useState<AgentNetworkLocalStatus | null>(null);
  const [name, setName] = useState("");
  const [creating, setCreating] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [statusUnavailable, setStatusUnavailable] = useState(false);
  const [proposals, setProposals] = useState<AgentNetworkContextProposal[]>([]);
  const [agents, setAgents] = useState<AgentNetworkAgent[]>([]);
  const [audit, setAudit] = useState<AgentNetworkAuditRecord[]>([]);
  const [auditRevision, setAuditRevision] = useState(0);
  const [recovery, setRecovery] = useState<AgentNetworkRecovery | null>(null);
  const collectionRequests = useRef({ status: 0, proposals: 0, agents: 0, audit: 0, recovery: 0 });
  const readingProposals = useRef(false);
  const [registering, setRegistering] = useState(false);
  const [pairing, setPairing] = useState(false);
  const [agentForm, setAgentForm] = useState(emptyAgentForm);
  useNetworkDraft(!!name || Object.entries(emptyAgentForm).some(([key, value]) => agentForm[key as keyof typeof agentForm] !== value));
  const [section, setSection] = useState<{ route: string; team?: Pick<ContextWorkspaceScope, "app" | "scope_id">[]; manageApp?: string; project?: ContextWorkspaceScope; answer?: string; request?: string; ask?: AgentNetworkContextRecipient; connect?: boolean; inviteSetup?: boolean; owner?: number; keepContext?: boolean; suggestion?: ApprovedSuggestion; tab: ClusterTab }>();
  const route = props.route ?? '/clusters';
  // Transfer the draft or setup click once. Do not replay either on remount.
  useLayoutEffect(() => {
    if (section?.ask || section?.answer || section?.request || section?.connect) setSection(current => current === section ? { ...current, ask: undefined, answer: undefined, request: undefined, connect: false } : current);
  }, [section]);
  const uncertain = useSyncExternalStore(subscribeSetup, () => unconfirmedSetup.has(route), () => false);
  const encodedId = route.startsWith("/clusters/") ? route.slice("/clusters/".length) : null;
  let routeNetworkId: string | null = null;
  if (encodedId !== null && encodedId !== "new" && encodedId !== "join") {
    try { routeNetworkId = decodeURIComponent(encodedId); } catch { /* Invalid Cluster URL. */ }
  }
  const localNetworks = status?.local_networks ?? [];
  const networkLabel = networkLabels(localNetworks);
  const clusterNames = new Map(localNetworks.map(n => [n.network_id, networkLabel(n)]));
  const savedNetwork = !status?.enabled || status.recovery_required ? undefined :
    localNetworks.find((network) => network.network_id === routeNetworkId);
  const selectedNetwork = statusUnavailable ? undefined : savedNetwork;
  const inboxes = status?.recovery_required ? undefined : selectedNetwork?.context_recipients;
  const linkedInboxes = inboxes?.length ? <LinkedInboxes network={selectedNetwork?.network_id} recipients={inboxes} open={() => openContext()}
    ask={selectedNetwork?.mls_epoch_update_required ? undefined : ask => showContext({ ask })} /> : null;
  const needsPeer = savedNetwork && !savedNetwork.context_recipients?.length &&
    !savedNetwork.pending_context_sends?.length && !savedNetwork.mls_epoch_update_required;
  function tabRef(value: ClusterTab) {
    if (value === "context") return contextTab;
    if (value === "access") return accessTab;
    if (value === "swarm" && selectedNetwork && activeTab === value) return focusNetworkName;
    return undefined;
  }
  const hasCluster = (status?.networks ?? 0) > 0 || localNetworks.length > 0;
  const enrolling = route === "/clusters" && props.enrollmentAgent !== undefined &&
    (props.enrollmentAgent !== "" || hasCluster);
  const defaultTab: ClusterTab = routeNetworkId ? 'swarm' : enrolling ? 'agents' : 'activity';
  const activeTab = section?.route === route ? section.tab : defaultTab;
  const inviteSetup = section?.route === route && section.inviteSetup && section.owner === enrollmentScope;
  const [sectionTitle, sectionDescription] = sectionCopy(activeTab, !!routeNetworkId);
  const sendEpoch = selectedNetwork?.mls_epoch;
  const canAdd = status?.enrollment_auth === "cloud_dpop_v1" && !!selectedNetwork && !selectedNetwork.mls_epoch_update_required;
  const canEnroll = status?.enrollment_available;
  const localPicker = status?.enrollment_auth === "cloud_dpop_v1" && isDeviceRef(selectedNetwork?.device_enrollment_ref);
  const cloudPicker = activeTab === "agents" && canAdd && localPicker && !!savedNetwork?.can_invite && !inviteSetup && canEnroll !== false;
  const showAgents = useCallback((target: string, manageApp?: string) => setSection({ route: target, tab: "agents", manageApp }), []);
  const openAgentPicker = useClusterAgentPicker(route, !!routeNetworkId && props.alphaEligible && props.enabled, activeTab === "agents" && canAdd, workspaceNode, props.onNavigate, showAgents);
  // Swarm's generic Add has no session to register. Use the same local picker as Overview.
  const destinations = props.enrollmentAgent === "" && route === "/clusters" && !section && !statusUnavailable
    && props.alphaEligible && props.enabled ? agentDestinations(status) : [];
  const onlyDestination = destinations.length === 1 ? destinations[0].network_id : undefined;
  useEffect(() => {
    if (onlyDestination) openAgentPicker("/clusters/" + encodeURIComponent(onlyDestination));
  }, [onlyDestination, openAgentPicker]);
  // A failed refresh keeps the draft mounted. Only live status supplies recipients and the epoch.
  const keepContext = activeTab === "access" && !!section?.keepContext;
  const openNote = section?.route === route && section.owner === enrollmentScope && (activeTab === "context" || keepContext) ? section : undefined;
  const contextNetwork = activeTab === "context" || keepContext ? savedNetwork : undefined;
  const contextUnavailable = !!contextNetwork && statusUnavailable;
  const [destination, setDestination] = useState('');
  const registrationNetwork = routeNetworkId ? selectedNetwork : localNetworks.find(network => network.network_id === destination);
  let roster = agents.filter(agent => !status?.removed_network_ids?.includes(agent.network_id));
  if (routeNetworkId) {
    roster = selectedNetwork ? agents.filter(agent => agent.network_id === routeNetworkId) : [];
  }
  const canRegister = !!registrationNetwork && !!status?.enabled && !status.recovery_required && !statusUnavailable;
  const rosterVisible = status?.enabled !== false && (activeTab === 'agents' || (activeTab === 'swarm' && !!selectedNetwork));
  const [rosterState, setRosterState] = useState<'loading' | 'ready' | 'failed'>('loading');
  const [rosterRevision, setRosterRevision] = useState(0);
  const first = useFirstConnect(route, status, savedNetwork, selectedNetwork && rosterState === 'ready' ? roster : undefined), { connecting } = first;

  const refreshNetworkStatus = useCallback(() => {
    const request = ++collectionRequests.current.status;
    return fetchAgentNetworkStatus().then((value) => {
      if (request !== collectionRequests.current.status) return false;
      setStatusUnavailable(false);
      setStatus(value);
      return true;
    }).catch(() => {
      if (request === collectionRequests.current.status) setStatusUnavailable(true);
      return false;
    });
  }, []);

  // A route change creates a distinct callback even when the form stays mounted.
  const refreshSaved = useCallback((uncertainRoute?: string) => {
    refreshNetworkStatus();
    if (uncertainRoute === "/clusters/new") setName("");
    if (uncertainRoute === route) {
      setMessage(null);
      return;
    }
    setMessage(!uncertainRoute ? "Cluster saved. You can open it from All Clusters." :
      "Guard couldn’t confirm the last request. Check your saved Clusters before trying again.");
  }, [refreshNetworkStatus, route, props.enabled, props.alphaEligible]);
  const workspace = useCallback((node: HTMLDivElement | null) => {
    workspaceNode.current = node;
    if (node) notifyNetworkSaved = refreshSaved;
    else if (notifyNetworkSaved === refreshSaved) notifyNetworkSaved = undefined;
  }, [refreshSaved]);

  function openNetwork(networkId: string) {
    if (notifyNetworkSaved !== refreshSaved) {
      notifyNetworkSaved?.();
      return;
    }
    props.onNavigate(`/clusters/${encodeURIComponent(networkId)}`);
  }

  function checkUnconfirmedSetup() {
    if (route === "/clusters/new") setName("");
    unconfirmedSetup.add(route);
    setupListeners.forEach(listener => listener());
    notifyNetworkSaved?.(route);
  }

  // Reviewing a request must not discard an unsent note, so Context stays mounted behind Access.
  function openAccess() {
    flushSync(() => setSection({ ...openNote, route, tab: "access", keepContext: activeTab === "context" || keepContext }));
    accessTab.current?.focus();
  }
  function openTab(tab: ClusterTab) {
    if (tab !== activeTab) setMessage(null);
    if (tab === "audit") setAuditRevision(value => value + 1);
    if (tab === "context") openContext(openNote?.project, openNote?.suggestion);
    else if (tab === "access") openAccess();
    else setSection({ route, tab });
  }
  function reviewRequest() {
    openAccess();
    reviewClusterRequest();
  }
  function openAllNetworks() {
    if (unconfirmedSetup.delete(route)) {
      setupListeners.forEach(listener => listener());
      setMessage(null);
    }
    props.onNavigate("/clusters");
  }
  async function createNetwork() {
    if (creating || !name.trim() || !status?.enabled || statusUnavailable || status.recovery_required) return;
    setCreating(true);
    setMessage(null);
    try {
      const displayName = name.trim();
      const created = await createAgentNetwork(displayName);
      if (typeof created.network_id !== "string" || !created.network_id.trim()) {
        checkUnconfirmedSetup();
        return;
      }
      setStatus((current) => {
        const networks = current?.local_networks ?? [];
        if (!current || networks.some((item) => item.network_id === created.network_id)) return current;
        return {
          ...current,
          networks: current.networks + 1,
          local_networks: [...networks,
          { network_id: created.network_id, display_name: displayName, can_invite: true }],
        };
      });
      setName("");
      openNetwork(created.network_id);
    } catch {
      checkUnconfirmedSetup();
    } finally {
      setCreating(false);
    }
  }
  useEffect(() => {
    if (!props.alphaEligible || !props.enabled) return;
    setSection(current => current?.route === route && current.tab === "agents" ? current : undefined);
    setDestination('');
    setRegistering(false);
    setAgentForm(emptyAgentForm);
    refreshNetworkStatus();
    window.addEventListener("focus", refreshNetworkStatus);
    return () => window.removeEventListener("focus", refreshNetworkStatus);
  }, [props.alphaEligible, props.enabled, refreshNetworkStatus, route, routeNetworkId]);
  const refreshNetworkContext = useCallback(function refreshProposals() {
    if (readingProposals.current) return;
    readingProposals.current = true;
    const generation = collectionRequests.current.proposals;
    const readError = "Guard could not read quarantined context.";
    void fetchAgentNetworkContextProposals().then((response) => {
      if (generation !== collectionRequests.current.proposals) return;
      if (!Array.isArray(response?.items)) throw new Error(readError);
      setProposals(response.items);
      setMessage((value) => value === readError ? null : value);
    }).catch(() => {
      if (generation === collectionRequests.current.proposals) setMessage(readError);
    }).finally(() => {
      readingProposals.current = false;
      if (generation !== collectionRequests.current.proposals) refreshProposals();
    });
  }, []);
  function refreshAfterContextReview() {
    collectionRequests.current.proposals += 1;
    refreshNetworkContext();
  }
  function confirmContextReview(id: string, state: AgentNetworkContextProposal["state"], digest?: string) {
    setProposals((items) => items.map((item) => item.package.package_id === id && item.verified_source?.ciphertext_digest === digest ? { ...item, state } : item));
    refreshAfterContextReview();
  }
  useEffect(() => {
    if (!props.alphaEligible || !props.enabled || activeTab !== 'context') return;
    refreshNetworkContext();
    const poll = window.setInterval(() => {
      if (document.visibilityState === 'visible') refreshNetworkContext();
    }, 10_000);
    return () => window.clearInterval(poll);
  }, [activeTab, props.alphaEligible, props.enabled, refreshNetworkContext]);
  useEffect(() => {
    if (!props.alphaEligible || !props.enabled || !rosterVisible) return;
    setRosterState('loading');
    const request = ++collectionRequests.current.agents;
    void fetchAgentNetworkAgents().then((response) => {
      if (request !== collectionRequests.current.agents) return;
      if (!Array.isArray(response?.items) || response.recovery_required) {
        setRosterState('failed');
        return;
      }
      setAgents(response.items);
      setRosterState('ready');
    }).catch(() => {
      if (request === collectionRequests.current.agents) setRosterState('failed');
    });
    const refresh = () => setRosterRevision(value => value + 1);
    window.addEventListener('focus', refresh);
    return () => {
      collectionRequests.current.agents++;
      window.removeEventListener('focus', refresh);
    };
  }, [rosterVisible, rosterRevision, route, props.alphaEligible, props.enabled]);
  useEffect(() => {
    if (!props.alphaEligible || !props.enabled || activeTab !== 'audit') return;
    const request = ++collectionRequests.current.audit;
    void fetchAgentNetworkAudit().then((response) => { if (request === collectionRequests.current.audit) {
      setAudit(response.items);
      setMessage(value => value === auditError ? null : value);
    } }).catch(() => { if (request === collectionRequests.current.audit) setMessage(auditError); });
  }, [auditRevision, activeTab, props.alphaEligible, props.enabled]);
  useEffect(() => {
    if (!props.alphaEligible || !props.enabled || activeTab !== 'audit') return;
    setRecovery(null);
    const request = ++collectionRequests.current.recovery;
    void fetchAgentNetworkRecovery().then((value) => { if (request === collectionRequests.current.recovery) setRecovery(value); }).catch(() => {
      if (request === collectionRequests.current.recovery) setMessage("Guard could not read Cluster recovery state.");
    });
    return () => { collectionRequests.current.recovery++; };
  }, [props.alphaEligible, props.enabled, status?.recovery_required, activeTab === 'audit']);
  async function pairAgent() {
    if (!canRegister || !registrationNetwork || pairing) return;
    setPairing(true);
    try {
      await registerAgentNetworkAgent({ ...agentForm, network_id: registrationNetwork.network_id });
      if (notifyNetworkSaved !== refreshSaved) return;
      setRegistering(false);
      setAgentForm(emptyAgentForm);
      setDestination("");
      setMessage("Agent registered. Compare the full fingerprint before verifying it.");
    } catch {
      if (notifyNetworkSaved === refreshSaved) {
        setMessage("Guard could not confirm registration. Check the refreshed roster and your public key.");
      }
    } finally {
      setPairing(false);
      setRosterRevision(value => value + 1);
    }
  }
  const changeAgent = async (agentId: string, action: 'approve' | 'pause' | 'revoke', body?: Record<string, string>) => {
    const updateError = "Guard could not confirm the update. Check the refreshed roster.";
    const mismatch = "The fingerprint doesn’t match. Check the agent and get its current fingerprint before trying again.";
    setMessage(current => current === updateError || current === mismatch ? null : current);
    try {
      await updateAgentNetworkAgent(agentId, action, body);
    } catch (error) {
      setMessage(error instanceof Error && error.message === "fingerprint_mismatch (409)" ? mismatch : updateError);
    } finally {
      collectionRequests.current.agents++;
      setRosterRevision(value => value + 1);
    }
  };
  if (!props.alphaEligible || !props.enabled || status?.enabled === false) return <NetworkUnavailable joining={route === "/clusters/join"} alphaEligible={props.alphaEligible} onNavigate={props.onNavigate}
    save={write => write().then(saved => { refreshNetworkStatus(); return saved; })} />;
  if (routeNetworkId && status?.removed_network_ids?.includes(routeNetworkId)) {
    return <DeviceRemoved open={openAllNetworks} />;
  }
  if (destinations.length) return <AgentDestinationPage status={status} open={openAgentPicker} back={() => setSection({ route, tab: "activity" })} />;
  const creatingNetwork = route === "/clusters/new", setup = creatingNetwork || route === "/clusters/join";
  const connectsFirst = !!status?.startable_apps?.length, canStart = status?.enabled && !statusUnavailable && !status.recovery_required;
  // Connecting apps keeps its screen while the Cluster it makes appears.
  const firstUse = route === "/clusters" && activeTab === "activity" && (first.running ||
    (status?.enabled && (!statusUnavailable || connectsFirst) && !status.recovery_required && !hasCluster));
  const quickRun = { onStart: first.onStart, onLeave: first.onLeave, onDone: (id?: string) => void refreshNetworkStatus().then(() => {
    first.settle(id ? `/clusters/${encodeURIComponent(id)}` : ""); setRosterRevision(v => v + 1); if (id) openNetwork(id); }) };
  const showCreation = creatingNetwork && !uncertain && canStart;
  const profiles = status?.enabled && !status.recovery_required && canEnroll !== false && status.enrollment_auth === "cloud_dpop_v1" &&
    <div hidden={statusUnavailable} inert={statusUnavailable}>
      <NetworkProfiles key={enrollmentScope} cloudProfile={props.cloudProfile} picker={cloudPicker} />
    </div>;
  const notices = <ClusterNotices message={message} recovering={!!status?.recovery_required} unavailable={statusUnavailable} retry={refreshNetworkStatus} />;
  const diagnostics = <NetworkDiagnostics status={status} unavailable={statusUnavailable} scoped={!!routeNetworkId} network={selectedNetwork} />;
  if (setup) return <div ref={workspace} className="mx-auto max-w-2xl space-y-4 pb-12">
    <div>
      {!showCreation && <BackToClusters open={openAllNetworks} />}
      <h1 className="text-2xl font-semibold tracking-tight text-brand-dark">{creatingNetwork ? "Create a Cluster" : "Join a Cluster"}</h1>
    </div>
    {notices}
    {!status && !statusUnavailable && <p role="status">Checking local access…</p>}
    {uncertain && <p role="alert" tabIndex={-1} ref={focusSetupError} className="text-brand-dark">
      Guard couldn’t confirm the {creatingNetwork ? "new Cluster" : "join"}. Open All Clusters to check what was saved on this device before trying again.
    </p>}
    {!uncertain && route === "/clusters/join" && status?.enabled && !status.recovery_required && (
      <div hidden={statusUnavailable} inert={statusUnavailable}>
        <NetworkJoinPanel inactive={statusUnavailable} key={enrollmentScope}
          onJoined={id => currentScope.current === enrollmentScope ? openNetwork(id) : refreshNetworkStatus()}
          onUnconfirmed={() => currentScope.current === enrollmentScope ? checkUnconfirmedSetup() : refreshNetworkStatus()}
          profiles={status.enrollment_auth === "cloud_dpop_v1"
            ? { cloudProfile: props.cloudProfile, canConnect: status.enrollment_available } : undefined} />
      </div>
    )}
    {showCreation && <ClusterCreateForm name={name} setName={setName} creating={creating} createNetwork={createNetwork}
      cancel={() => { setName(""); props.onNavigate("/clusters"); }} join={() => props.onNavigate("/clusters/join")} />}
    {diagnostics}
  </div>;
  const title = selectedNetwork ? networkLabel(selectedNetwork) : routeNetworkId ? "Cluster workspace" : "Clusters";
  const startActions = canStart && !firstUse && !routeNetworkId && activeTab === "activity" && <StartActions navigate={props.onNavigate} />;
  return <div ref={workspace} className="space-y-6 pb-12">
    <ClusterHeader title={title}
      description={routeNetworkId || firstUse ? undefined : "Private spaces where your agents and teammates work together."}
      back={routeNetworkId ? openAllNetworks : undefined} actions={startActions} />
    {!(firstUse && connectsFirst) && <ClusterTabs scoped={!!routeNetworkId} active={activeTab} name={selectedNetwork && networkLabel(selectedNetwork)} tabRef={tabRef}
      open={openTab} />}
    {notices}
    {firstUse && <FirstCluster status={status} found={props.localApps} navigate={props.onNavigate} refresh={refreshNetworkStatus} manage={() => openTab("agents")} {...quickRun} />}
    {!routeNetworkId && activeTab === "activity" && !firstUse && <section aria-label="Your Clusters">
      {status || statusUnavailable ? null : <ClusterListSkeleton />}
      {canStart && <ClusterList networks={localNetworks} open={openNetwork} label={networkLabel} />}
      {diagnostics}
    </section>}
    {routeNetworkId && !selectedNetwork && !statusUnavailable && !status?.recovery_required && <p role="status">
      {status ? "This Cluster is no longer on this device." : "Checking membership…"}
    </p>}
    {savedNetwork && <Activity mode={(selectedNetwork || first.running) && activeTab === 'swarm' ? 'visible' : 'hidden'} key={JSON.stringify([enrollmentScope, savedNetwork.network_id, savedNetwork.device_enrollment_ref])}>
      <section className="space-y-6" aria-label="Cluster overview">
        {savedNetwork.mls_epoch_update_required && <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 rounded-lg bg-[#eef0ff] px-4 py-3 text-sm text-brand-dark">
          <p role="status"><strong className="font-semibold">{keyStatus(savedNetwork)}</strong> {savedNetwork.can_invite
            ? "Refresh them before you share anything new here." : "Ask the owner to refresh them. If they send you an update, apply it under Access."}</p>
          {savedNetwork.can_invite && <ActionButton variant="outline" onClick={openAccess}>Review access</ActionButton>}
        </div>}
        {needsPeer && savedNetwork.messaging_setup && <ConnectDevices onConnect={() => showContext({ connect: true })} />}
        {connecting && <NetworkConnectApps helpers={status?.startable_apps ?? []} found={props.localApps} used={status?.used_apps} existing={savedNetwork} navigate={props.onNavigate} {...quickRun} />}
        {!connecting && status?.enrollment_auth === "cloud_dpop_v1" && isDeviceRef(savedNetwork.device_enrollment_ref) && savedNetwork.device_enrollment_ref &&
          <Suspense fallback={null}><OverviewConversation connectApps={savedNetwork.mls_epoch_update_required ? undefined : first.connect} paused={savedNetwork.mls_epoch_update_required} shareAnswer={text => openContext(undefined, undefined, text)} team={section?.route === route && section.owner === enrollmentScope ? section.team : undefined} network={savedNetwork.network_id}
            inboxes={inboxes} epoch={selectedNetwork?.mls_epoch} shareRequest={!status.recovery_required && (savedNetwork.context_recipients?.length || (needsPeer && savedNetwork.messaging_setup))
              ? (request, ask) => showContext({ request, ask, connect: !!needsPeer }) : undefined}
            canStart={savedNetwork.can_start_codex === true} canStartOmp={savedNetwork.can_start_omp === true} settings={localPicker && canAdd && !status?.recovery_required ? openCigarSettings : undefined}
            rosterReady={rosterState==="ready"} rosterLoading={rosterState==="loading"} nativeSetup={savedNetwork.local_app_setup === true} device={savedNetwork.device_enrollment_ref} apps={roster.filter(a=>a.state==="local").map(a=>a.provider)} /></Suspense>}
        {linkedInboxes}
        <div className="flex flex-wrap items-center gap-3">
          {canAdd && <ActionButton type="button" onClick={() => openAgentPicker(route)} variant={connecting || roster.some(a => a.state === "local") ? "outline" : "primary"}>Add an agent</ActionButton>}
          {savedNetwork.can_invite && <InviteShortcut key={savedNetwork.network_id} review={reviewRequest} />}
        </div>
        {!connecting && <NetworkSwarm key={savedNetwork.network_id} clusterName={networkLabel(savedNetwork)} agents={roster} hasInboxes={!!linkedInboxes} canInvite={savedNetwork.can_invite}
          canAdd={canAdd} manageApp={localPicker && canAdd ? app => openAgentPicker(route, app) : undefined} retry={() => setRosterRevision(v => v + 1)}
          loading={rosterState === 'loading'} unavailable={rosterState === 'failed' || !!status?.recovery_required} />}
      </section>
    </Activity>}
    {(keepContext || !['swarm', 'activity', 'access'].includes(activeTab)) && (!routeNetworkId || selectedNetwork || contextUnavailable) && (
    <section hidden={contextUnavailable || keepContext} inert={contextUnavailable || keepContext} className={selectedNetwork && activeTab === "agents" ? "sr-only" : "space-y-6"}>
      <h2 className="sr-only">{sectionTitle}</h2>
      <p className="max-w-2xl text-sm leading-6 text-slate-600">{sectionDescription}</p>
      {contextNetwork && needsPeer && <ConnectHint messaging={!!contextNetwork.messaging_setup}
        invite={contextNetwork.can_invite && <InviteShortcut key={contextNetwork.network_id} review={reviewRequest} />} />}
      {contextNetwork?.messaging_setup && !contextNetwork.mls_epoch_update_required && !status?.recovery_required &&
        <NetworkMessaging key={enrollmentScope + ":" + contextNetwork.network_id + ":" + contextNetwork.mls_epoch}
          network={contextNetwork.network_id} recipients={contextNetwork.context_recipients}
          startSetup={!!needsPeer && !contextUnavailable && section?.owner === enrollmentScope && section.route === route && section.connect}
          refresh={refreshNetworkStatus} status={status ?? undefined} cloudProfile={props.cloudProfile} />}
      {activeTab === "agents" && !routeNetworkId && !statusUnavailable && !props.enrollmentAgent &&
        <AgentDestinations status={status} open={openAgentPicker} />}
      {contextNetwork && <NetworkContextPanel ask={openNote?.ask} unavailableStatus={contextUnavailable} request={openNote?.request}
        answer={openNote?.answer} chooseAgent={canAdd && localPicker && !status?.recovery_required ? () => openAgentPicker(route) : undefined} setup={openCigarSettings} suggestion={section?.owner === enrollmentScope ? section.suggestion : undefined} initialProject={section?.owner === enrollmentScope ? section.project : undefined} epoch={sendEpoch} rekeyRequired={contextNetwork.mls_epoch_update_required} key={`${enrollmentScope}:${contextNetwork.network_id}`} proposals={proposals} networkId={contextNetwork.network_id} recipients={selectedNetwork?.context_recipients ?? []} pendingSends={contextNetwork.pending_context_sends} onOutboxChange={refreshNetworkStatus} onRefresh={refreshAfterContextReview} onUpdate={confirmContextReview} />}
    </section>
    )}
    {/* Stays mounted between sections so a change in progress keeps its controls disabled. */}
    <div hidden={activeTab !== "work" || contextUnavailable} inert={contextUnavailable}>
      <NetworkWorkPanel key={routeNetworkId ?? ""} networkId={routeNetworkId} onNavigate={props.onNavigate} active={activeTab === 'work' && (!routeNetworkId || !!selectedNetwork)} />
    </div>
    {routeNetworkId && <section aria-label="Access" hidden={activeTab !== "access" && !(activeTab === "agents" && savedNetwork?.can_invite)}>
      <ClusterAccess cloudSetup={profiles} only={activeTab === "access" ? undefined : "profiles"}
        networkLabel={networkLabel} savedNetwork={savedNetwork} selectedNetwork={selectedNetwork}
        statusUnavailable={statusUnavailable} refreshNetworkStatus={refreshNetworkStatus}
        connectOwner={canAdd && canEnroll ? () => setSection({ route, tab: "agents", owner: enrollmentScope, inviteSetup: true }) : undefined} />
      {activeTab === "access" && diagnostics}
    </section>}
    {activeTab === 'agents' && status?.enabled && !status.recovery_required && (!routeNetworkId || savedNetwork)
      ? <div hidden={statusUnavailable} inert={statusUnavailable}>
          <NetworkEnrollmentPanel refreshCluster={refreshNetworkStatus} inactive={statusUnavailable} key={enrollmentScope} suggestion={props.cloudProfile?.display_name ?? undefined} initialAgent={route === "/clusters" ? props.enrollmentAgent : undefined} scope={routeNetworkId ?? undefined} status={status}
            continueMessaging={inviteSetup ? reviewRequest : undefined} continueLabel={inviteSetup ? "Return to join request" : undefined}
            selection={!inviteSetup && selectedNetwork ? { cloudPicker, choose: openContext, setup: openCigarSettings, apps: props.localApps, failed: rosterState === "failed",
              manageApp: section?.route === route ? section.manageApp : undefined, onManageOpened: () => setSection(s => s === section && s?.manageApp ? { ...s, manageApp: undefined } : s),
              startable: [...(selectedNetwork.can_start_codex ? ["codex"] : []), ...(selectedNetwork.can_start_omp ? ["omp"] : [])],
              openConversation: localPicker && !selectedNetwork.mls_epoch_update_required
                ? team => setSection({ route, tab: "swarm", owner: enrollmentScope, team }) : undefined,
              roster: rosterState === "ready" ? roster : undefined, refresh: () => setRosterRevision(v => v + 1) } : undefined}
            checks={props.onCheckApp && { apps: props.localApps, onCheck: props.onCheckApp }} onNavigate={props.onNavigate} />
          {!selectedNetwork?.local_app_setup && <DesktopAppHints apps={status.desktop_apps} onReview={selectedNetwork ? () => openContext() : undefined} />}
        </div> : null}
    {activeTab === "agents" && linkedInboxes}
    {savedNetwork && !savedNetwork.can_invite && activeTab === "agents" && profiles}
    {activeTab === 'agents' && !localPicker && rosterState === 'failed' && <div role="status">
      Guard could not read the live agent roster. <ActionButton variant="quiet" onClick={() => setRosterRevision(v => v + 1)}>Retry app list</ActionButton>
    </div>}
    {activeTab === 'agents' && (!routeNetworkId || selectedNetwork) ? <section aria-label="Added agents" className="space-y-4">
      <h2 className="text-base font-semibold text-brand-dark">{routeNetworkId ? "Agents in this Cluster" : "Agents on this device"}</h2>
      {rosterState === 'loading' && <p role={localPicker ? undefined : "status"} className="text-sm text-slate-600">Loading agents…</p>}
      {rosterState === 'ready' && !roster.length && !linkedInboxes && <p className="text-sm text-slate-600">{routeNetworkId ? "No agents in this Cluster yet." : "No agents on this device yet."}</p>}
      {rosterState === 'ready' && roster.length > 0 && <div className="divide-y divide-brand-dark/10 border-y border-brand-dark/10">{roster.map(agent => (
        <NetworkAgentRecord key={JSON.stringify([agent.network_id, agent.agent_id, agent.fingerprint_prefix, agent.state])} agent={agent} change={changeAgent} cluster={clusterNames.get(agent.network_id)} inCluster={!!routeNetworkId} />
      ))}</div>}
      <ManualPairing open={registering} toggle={() => setRegistering(value => !value)} busy={pairing} form={agentForm} setForm={setAgentForm}
        networks={localNetworks} label={networkLabel} network={registrationNetwork?.network_id} fixed={!!routeNetworkId} choose={setDestination}
        ready={canRegister} submit={pairAgent} />
    </section> : null}
    {activeTab === 'audit' ? <section className="space-y-6" aria-live="polite">
      {recovery?.required ? <div className="rounded-lg border border-amber-200 bg-amber-50 p-4"><p className="font-semibold text-amber-900">Local Cluster recovery is required.</p><p className="mb-3 mt-1 text-sm leading-6 text-amber-900">Verify the encrypted state before resuming member activity.</p><ActionButton variant="outline" onClick={() => void acknowledgeAgentNetworkRecovery().then(value => { collectionRequests.current.recovery++; setRecovery(value); refreshNetworkStatus(); })}>Acknowledge recovery</ActionButton></div> : null}
      <ClusterHistory items={audit} /></section> : null}
    {!routeNetworkId && profiles && <div hidden={activeTab !== "agents"} inert={activeTab !== "agents"}>{profiles}</div>}
  </div>;
}
