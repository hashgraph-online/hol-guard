import { useCallback, useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore } from "react";
import QRCode from "react-qr-code";
import type { GuardCloudUserProfile } from "./guard-types";
import { HiMiniBeaker } from "react-icons/hi2";
import { NetworkStart } from "./network-start";
import { ActionButton, Badge, SectionLabel } from "./approval-center-primitives";
import { NetworkUnavailable } from "./network-unavailable";
import { acknowledgeAgentNetworkRecovery, createAgentNetwork, fetchAgentNetworkAgents, fetchAgentNetworkAudit, fetchAgentNetworkContextProposals, fetchAgentNetworkRecovery, fetchAgentNetworkStatus, registerAgentNetworkAgent, updateAgentNetworkAgent, type AgentNetworkAgent, type AgentNetworkAuditRecord, type AgentNetworkContextProposal, type AgentNetworkLocalStatus, type AgentNetworkRecovery } from "./guard-api";
import { NetworkWorkPanel } from "./network-work-panel";
import { NetworkContextPanel } from "./network-context-panel";
import { NetworkEnrollmentPanel } from "./network-enrollment";
import { NetworkInvitePanel, NetworkJoinPanel, NetworkMembershipUpdateHistory, NetworkMembershipUpdatePanel } from "./network-pairing";
import { WorkspacePageHeader } from "./workspace-page-header";
import { NetworkDiagnostics } from "./network-diagnostics";
import { NetworkSwarm } from "./network-swarm";
import { NetworkProfiles, useEnrollmentScope } from "./network-profiles";
import { NetworkAppChecks, type LocalApps } from "./network-app-checks";

// Let the new label reach the accessibility tree before moving focus.
function focusNetworkName(input: HTMLInputElement | null) {
  if (!input) return;
  window.setTimeout(() => {
    if (input.isConnected && document.activeElement === document.body) input.focus();
  }, 120);
}

function focusSetupError(node: HTMLParagraphElement | null) {
  if (node && document.activeElement === document.body) node.focus();
}

function keyStatus(network: NonNullable<AgentNetworkLocalStatus["local_networks"]>[number]) {
  if (network.mls_epoch_update_required) return "Keys need an update.";
  if (network.mls_epoch == null) return "Key status unavailable.";
  return `Local key epoch ${network.mls_epoch}.`;
}

function sectionCopy(tab: string, inNetwork: boolean) {
  if (tab === "activity") return ["Encrypted activity, at a glance", "Accepted, delivered, decrypted, displayed, and acknowledged remain separate states."];
  if (tab === "agents") return ["Members and trust", "Verify fingerprints and capabilities before an agent can share context."];
  if (tab === "context") return ["Quarantined context proposals", "Review packages from verified Network members before keeping them in CIGAR."];
  if (tab === "work") {
    let detail = "Work across this device. Check the executor before assuming a running task has stopped.";
    if (inNetwork) detail = "Requests admitted from this Network. Each run needs local approval.";
    return ["Bounded delegation", detail];
  }
  if (tab === "policies") return ["Admission policy", "Choose who may join, what may be shared, and which actions require approval."];
  return ["Local audit", "Receipts contain decisions and digests without conversation content."];
}


// The lazy workspace can remount while a save is in flight. Only its current
// instance may react to completion. No membership or credentials are retained.
let notifyNetworkSaved: ((uncertainRoute?: string) => void) | undefined;
// Only the two setup paths can be marked. Acknowledge each via All Networks.
const unconfirmedSetup = new Set<string>();
const setupListeners = new Set<() => void>();
function subscribeSetup(listener: () => void) {
  setupListeners.add(listener);
  return () => { setupListeners.delete(listener); };
}

const emptyAgentForm = { agent_id: "", display_name: "", provider: "api", fingerprint_sha256: "", capability_digest: "", public_key: "" };

export function NetworkWorkspace(props: { localApps?: LocalApps; onCheckApp?: (harness: string) => void; cloudWorkspace?: string | null; cloudProfile?: GuardCloudUserProfile | null; enrollmentAgent?: string; alphaEligible: boolean; enabled: boolean; route?: string; onNavigate: (path: string) => void }) {
  const enrollmentScope = useEnrollmentScope(props.cloudProfile, props.cloudWorkspace);
  const currentScope = useRef(enrollmentScope);
  useLayoutEffect(() => { currentScope.current = enrollmentScope; }, [enrollmentScope]);
  const [status, setStatus] = useState<AgentNetworkLocalStatus | null>(null);
  const [name, setName] = useState("");
  const [creating, setCreating] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [statusUnavailable, setStatusUnavailable] = useState(false);
  const [proposals, setProposals] = useState<AgentNetworkContextProposal[]>([]);
  const [agents, setAgents] = useState<AgentNetworkAgent[]>([]);
  const [audit, setAudit] = useState<AgentNetworkAuditRecord[]>([]);
  const [recovery, setRecovery] = useState<AgentNetworkRecovery | null>(null);
  const collectionRequests = useRef({ status: 0, proposals: 0, agents: 0, audit: 0, recovery: 0 });
  const readingProposals = useRef(false);
  const [registering, setRegistering] = useState(false);
  const [pairing, setPairing] = useState(false);
  const [agentForm, setAgentForm] = useState(emptyAgentForm);
  const [section, setSection] = useState<{ route: string; tab: 'swarm' | 'activity' | 'agents' | 'context' | 'work' | 'policies' | 'audit' }>();
  const route = props.route ?? '/networks';
  const uncertain = useSyncExternalStore(subscribeSetup, () => unconfirmedSetup.has(route), () => false);
  let routeNetworkId: string | null = null;
  if (route.startsWith('/networks/')) {
    const encodedId = route.slice('/networks/'.length);
    if (!['new', 'join'].includes(encodedId)) {
      try {
        routeNetworkId = decodeURIComponent(encodedId);
      } catch {
        routeNetworkId = null;
      }
    }
  }
  const localNetworks = status?.local_networks ?? [];
  const savedNetwork = !status?.enabled || status.recovery_required ? undefined :
    localNetworks.find((network) => network.network_id === routeNetworkId);
  const selectedNetwork = statusUnavailable ? undefined : savedNetwork;
  const defaultTab = routeNetworkId ? 'swarm' : props.enrollmentAgent && route === '/networks' ? 'agents' : 'activity';
  const activeTab = section?.route === route ? section.tab : defaultTab;
  const [sectionTitle, sectionDescription] = sectionCopy(activeTab, !!routeNetworkId);
  const sendEpoch = selectedNetwork?.mls_epoch;
  const [destination, setDestination] = useState('');
  const registrationNetwork = routeNetworkId ? selectedNetwork : localNetworks.find(network => network.network_id === destination);
  let roster = agents;
  if (routeNetworkId) {
    roster = selectedNetwork ? agents.filter(agent => agent.network_id === routeNetworkId) : [];
  }
  const canRegister = !!registrationNetwork && !!status?.enabled && !status.recovery_required && !statusUnavailable;
  const rosterVisible = status?.enabled !== false && (activeTab === 'agents' || (activeTab === 'swarm' && !!selectedNetwork));
  const [rosterState, setRosterState] = useState<'loading' | 'ready' | 'failed'>('loading');
  const [rosterRevision, setRosterRevision] = useState(0);

  const refreshNetworkStatus = useCallback(() => {
    const request = ++collectionRequests.current.status;
    void fetchAgentNetworkStatus().then((value) => {
      if (request !== collectionRequests.current.status) return;
      setStatusUnavailable(false);
      setStatus(value);
    }).catch(() => {
      if (request === collectionRequests.current.status) setStatusUnavailable(true);
    });
  }, []);

  // A route change creates a distinct callback even when the form stays mounted.
  const refreshSaved = useCallback((uncertainRoute?: string) => {
    refreshNetworkStatus();
    if (uncertainRoute === "/networks/new") setName("");
    if (uncertainRoute === route) {
      setMessage(null);
      return;
    }
    setMessage(!uncertainRoute ? "Network saved. You can open it from All Networks." :
      "Guard couldn’t confirm the last request. Check your saved Networks before trying again.");
  }, [refreshNetworkStatus, route, props.enabled, props.alphaEligible]);
  const workspace = useCallback((node: HTMLDivElement | null) => {
    if (node) notifyNetworkSaved = refreshSaved;
    else if (notifyNetworkSaved === refreshSaved) notifyNetworkSaved = undefined;
  }, [refreshSaved]);

  function openNetwork(networkId: string) {
    if (notifyNetworkSaved !== refreshSaved) {
      notifyNetworkSaved?.();
      return;
    }
    props.onNavigate(`/networks/${encodeURIComponent(networkId)}`);
  }

  function checkUnconfirmedSetup() {
    if (route === "/networks/new") setName("");
    unconfirmedSetup.add(route);
    setupListeners.forEach(listener => listener());
    notifyNetworkSaved?.(route);
  }

  function openAllNetworks() {
    if (unconfirmedSetup.delete(route)) {
      setupListeners.forEach(listener => listener());
      setMessage(null);
    }
    props.onNavigate("/networks");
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
    setSection(undefined);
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
    setAgents([]);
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
    void fetchAgentNetworkAudit().then((response) => { if (request === collectionRequests.current.audit) setAudit(response.items); }).catch(() => setMessage("Guard could not read local Network audit."));
  }, [activeTab, props.alphaEligible, props.enabled]);
  useEffect(() => {
    if (!props.alphaEligible || !props.enabled || activeTab !== 'audit') return;
    setRecovery(null);
    const request = ++collectionRequests.current.recovery;
    void fetchAgentNetworkRecovery().then((value) => { if (request === collectionRequests.current.recovery) setRecovery(value); }).catch(() => {
      if (request === collectionRequests.current.recovery) setMessage("Guard could not read Network recovery state.");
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
  const changeAgent = async (agentId: string, action: 'pause' | 'revoke') => {
    const updateError = "Guard could not confirm the update. Check the refreshed roster.";
    setMessage(current => current === updateError ? null : current);
    try {
      await updateAgentNetworkAgent(agentId, action);
    } catch {
      setMessage(updateError);
    } finally {
      collectionRequests.current.agents++;
      setRosterRevision(value => value + 1);
    }
  };
  if (!props.alphaEligible || !props.enabled || status?.enabled === false) return <NetworkUnavailable alphaEligible={props.alphaEligible} onNavigate={props.onNavigate} />;
  const tabs = routeNetworkId ? [['swarm', 'Swarm'], ['agents', 'Agents'], ['context', 'Context'], ['work', 'Work']] as const : [
    ['activity', 'Activity'], ['agents', 'Agents'], ['context', 'Context'],
    ['work', 'Work'], ['policies', 'Policies'], ['audit', 'Audit'],
  ] as const;
  const creatingNetwork = route === "/networks/new";
  const setup = creatingNetwork || route === "/networks/join";
  const setupTitle = creatingNetwork ? "Create a Network" : "Join a Network";
  const firstUse = route === "/networks" && activeTab === "activity" && status?.enabled &&
    !statusUnavailable && !status.recovery_required && status.networks === 0 && !localNetworks.length;
  const showCreation = creatingNetwork && !uncertain && status?.enabled && !statusUnavailable && !status.recovery_required;
  const membership = <section className={setup ? "mx-auto max-w-2xl" : "rounded-2xl border border-brand-dark/10 bg-surface-1 p-6 sm:p-8"}>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          {setup ? <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-brand-dark">
            {setupTitle}
          </h1> : <h2 className="text-xl font-semibold text-brand-dark">{selectedNetwork?.display_name ?? "Your Networks"}</h2>}
          {route === "/networks" ? (
            <p className="mt-2 text-sm text-brand-dark/80">Create a private space or connect to one you’ve been invited to.</p>
          ) : null}
        </div>
        {(routeNetworkId || (setup && !showCreation)) && (
          <ActionButton variant="quiet" onClick={openAllNetworks}>All Networks</ActionButton>
        )}
        {status?.enabled && !statusUnavailable && !status.recovery_required && route === "/networks" && (
          <div className="flex flex-wrap gap-2">
            <ActionButton variant="quiet" onClick={() => props.onNavigate("/networks/join")}>Join a Network</ActionButton>
            <ActionButton onClick={() => props.onNavigate("/networks/new")}>Create a Network</ActionButton>
          </div>
        )}
      </div>
      {setup && !status && !statusUnavailable && <p role="status">Checking local access…</p>}
      {setup && uncertain && <p role="alert" tabIndex={-1} ref={focusSetupError} className="mt-4 text-brand-dark">
        Guard couldn’t confirm the {creatingNetwork ? "new Network" : "join"}. Open All Networks to check what was saved on this device before trying again.
      </p>}
      {!uncertain && route === "/networks/join" && status?.enabled && !status.recovery_required && (
        <div hidden={statusUnavailable} inert={statusUnavailable}>
          <NetworkJoinPanel key={enrollmentScope}
            onJoined={id => currentScope.current === enrollmentScope ? openNetwork(id) : refreshNetworkStatus()}
            onUnconfirmed={() => currentScope.current === enrollmentScope ? checkUnconfirmedSetup() : refreshNetworkStatus()}
            profiles={status.enrollment_auth === "cloud_dpop_v1"
              ? { cloudProfile: props.cloudProfile } : undefined} />
        </div>
      )}
      {route === "/networks" && !statusUnavailable && !status?.recovery_required && localNetworks.length > 0 ? (
        <ul aria-label="Local Networks" className="mt-5 divide-y divide-brand-dark/15 border-y border-brand-dark/15">
          {localNetworks.map((network) => (
            <li key={network.network_id} className="flex flex-wrap items-center justify-between gap-x-4 py-3">
              <div className="min-w-0">
                <ActionButton variant="quiet" onClick={() => openNetwork(network.network_id)}>{network.display_name}</ActionButton>
                <span className="block break-all px-3 text-xs text-slate-600">{network.network_id}</span>
              </div>
              <span className="px-3 py-1 text-sm text-slate-700">
                {network.can_invite ? "Owner" : "Member"} · {keyStatus(network)}
              </span>
            </li>
          ))}
        </ul>
      ) : null}
      {savedNetwork?.can_invite && (
        <div hidden={statusUnavailable} inert={statusUnavailable}>
          <NetworkInvitePanel key={savedNetwork.network_id} networkId={savedNetwork.network_id} name={savedNetwork.display_name} />
        </div>
      )}
      {selectedNetwork?.can_invite ? (
        <>
          <NetworkMembershipUpdateHistory key={`updates-${selectedNetwork.network_id}`} networkId={selectedNetwork.network_id}
            rekeyEpoch={selectedNetwork.mls_epoch} rekeyRequired={selectedNetwork.mls_epoch_update_required}
            onRekey={refreshNetworkStatus} />
          <details className="mt-4 text-sm text-brand-dark">
            <summary className="cursor-pointer font-medium">Open the join screen on another device</summary>
            <div className="mt-3 inline-block rounded-lg bg-white p-3">
              <QRCode value="hol-guard-desktop://networks/join" size={128}
                aria-label="Open the Guard Desktop join screen" />
            </div>
          </details>
        </>
      ) : null}
      {selectedNetwork && !selectedNetwork.can_invite ? (
        <>
          {selectedNetwork.mls_epoch_update_required && <p className="mt-4 text-sm text-slate-700" role="status">
            Ask the Network owner to refresh its keys before you send more context.
          </p>}
          <NetworkMembershipUpdatePanel key={selectedNetwork.network_id} networkId={selectedNetwork.network_id}
            onApplied={refreshNetworkStatus} />
        </>
      ) : null}
      {showCreation ? (
        <form className="mt-3 sm:mt-5 sm:border-t border-brand-dark/15 sm:pt-5" onSubmit={(event) => {
          event.preventDefault();
          void createNetwork();
        }}>
          <label className="block text-sm font-semibold text-brand-dark" htmlFor="network-name">Network name</label>
          <input id="network-name" aria-describedby="network-start-hint" enterKeyHint="done" placeholder="Research team" value={name} maxLength={120}
            onChange={(event) => setName(event.target.value)} disabled={creating}
            className="mt-2 w-full max-w-md rounded-lg border border-brand-dark/25 bg-white px-3 py-2 text-brand-dark" ref={focusNetworkName} />
          <div className="mt-2 sm:mt-4 flex flex-wrap gap-3">
            <ActionButton variant="quiet" disabled={creating} onClick={() => {
              setName("");
              props.onNavigate("/networks");
            }}>Cancel</ActionButton>
            <ActionButton className="bg-blue-700! hover:bg-blue-800!" type="submit" disabled={creating || !name.trim()}>
              {creating ? "Creating Network…" : "Create Network"}
            </ActionButton>
          </div>
          <p id="network-start-hint" className="mt-4 text-base leading-relaxed text-slate-700">Only this device will be connected. You can invite someone or add an agent later.</p>
          <div className="mt-6 flex flex-wrap items-center gap-1 border-t border-slate-200 pt-3 text-sm text-slate-700">
            Have an invite?
            <ActionButton type="button" variant="quiet" disabled={creating} onClick={() => props.onNavigate("/networks/join")}>Join a Network</ActionButton>
          </div>
        </form>
      ) : null}
      {message ? <p className="mt-4 text-sm text-brand-dark" role="status">{message}</p> : null}
      {status?.recovery_required && !statusUnavailable && (
        <p role="status">Recover the local keys before opening a Network.</p>
      )}
      {statusUnavailable ? (
        <div className="mt-4 flex flex-wrap items-center gap-2 text-sm text-brand-dark">
          <p role="status">Guard could not refresh local Networks.</p>
          <ActionButton variant="outline" onClick={refreshNetworkStatus}>Retry</ActionButton>
        </div>
      ) : null}
      <NetworkDiagnostics status={status} unavailable={statusUnavailable} scoped={!!routeNetworkId} network={selectedNetwork} />
  </section>;
  if (setup) return <div ref={workspace} className="py-4 pb-12">{membership}</div>;
  const showMembershipFirst = !firstUse && !routeNetworkId && activeTab === 'activity';
  const profiles = status?.enabled && !status.recovery_required && status.enrollment_auth === "cloud_dpop_v1" &&
    <div hidden={statusUnavailable} inert={statusUnavailable}>
      <NetworkProfiles key={enrollmentScope} cloudProfile={props.cloudProfile} />
    </div>;
  return <div ref={workspace} className="space-y-8 pb-12">
    {firstUse ? <>
      <NetworkStart navigate={props.onNavigate} />
      {message && <p role="status">{message}</p>}
    </> : <WorkspacePageHeader title={selectedNetwork?.display_name ?? (routeNetworkId ? "Network workspace" : "Networks")}
      description={routeNetworkId ? `Network ${routeNetworkId} · local membership record` : "Manage your private spaces and the agents that use them."}
      actions={<Badge tone="warning"><HiMiniBeaker aria-hidden="true" />Alpha</Badge>} />}
    {!routeNetworkId && profiles}
    <nav className="flex flex-wrap gap-1 sm:gap-2 border-b border-slate-200" aria-label="Network sections">{tabs.map(([value, label]) => <button key={value} type="button" onClick={() => { setSection({ route, tab: value }); if (value === 'context') refreshNetworkStatus(); }} className={`min-h-11 grow ${routeNetworkId ? "basis-[23%]" : "basis-[30%]"} sm:flex-none whitespace-nowrap border-b-2 px-1 sm:px-3 text-sm font-medium ${activeTab === value ? 'border-brand-blue text-blue-700' : 'border-transparent text-slate-600'}`} aria-current={activeTab === value ? 'page' : undefined}>{label}</button>)}</nav>
    {showMembershipFirst && membership}
    {savedNetwork && activeTab === "agents" && profiles}
    {routeNetworkId && !selectedNetwork && !statusUnavailable && !status?.recovery_required && <p role="status">
      {status ? "This Network is no longer on this device." : "Checking membership…"}
    </p>}
    {activeTab === 'swarm' && selectedNetwork && (
      <section className="space-y-4" aria-label="Network Swarm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-xl font-semibold text-brand-dark">Network agents</h2>
          {status?.enrollment_auth === "cloud_dpop_v1" && !status.recovery_required && !statusUnavailable &&
            !selectedNetwork.mls_epoch_update_required && <ActionButton type="button" onClick={() => {
            setSection({ route, tab: 'agents' });
            requestAnimationFrame(() => document.querySelector<HTMLElement>("[data-enrollment-title]")?.focus());
          }}>Add an agent</ActionButton>}
          <Badge tone="info">{selectedNetwork.can_invite ? "Owner" : "Member"}</Badge>
        </div>
        <p className="text-sm text-slate-600">
          {keyStatus(selectedNetwork)}
          {" "}Pairing records are stored on this device. Online status is unknown.
        </p>
        <NetworkSwarm key={selectedNetwork.network_id} agents={roster}
          loading={rosterState === 'loading'} unavailable={rosterState === 'failed' || !!status?.recovery_required} />
      </section>
    )}
    {!firstUse && activeTab !== 'swarm' && (!routeNetworkId || selectedNetwork) && (
    <section className="rounded-2xl border border-brand-dark/10 bg-white p-6">
      <SectionLabel>{tabs.find(([value]) => value === activeTab)?.[1] ?? "Activity"}</SectionLabel>
      <h2 className="mt-2 text-xl font-semibold text-brand-dark">{sectionTitle}</h2>
      <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500">{sectionDescription}</p>
      {activeTab === "context" && selectedNetwork && <NetworkContextPanel epoch={sendEpoch} rekeyRequired={selectedNetwork.mls_epoch_update_required} key={`${enrollmentScope}:${selectedNetwork.network_id}`} proposals={proposals} networkId={selectedNetwork.network_id} recipients={selectedNetwork.context_recipients ?? []} pendingSends={selectedNetwork.pending_context_sends} onOutboxChange={refreshNetworkStatus} onRefresh={refreshAfterContextReview} onUpdate={confirmContextReview} />}
      <NetworkWorkPanel key={routeNetworkId ?? ""} networkId={routeNetworkId} onNavigate={props.onNavigate} active={activeTab === 'work' && (!routeNetworkId || !!selectedNetwork)} />
    </section>
    )}
    {activeTab === 'agents' && status?.enabled && !status.recovery_required && (!routeNetworkId || savedNetwork)
      ? <div hidden={statusUnavailable} inert={statusUnavailable}>
          {status.enrollment_auth === "cloud_dpop_v1" && props.onCheckApp && <NetworkAppChecks apps={props.localApps} onCheck={props.onCheckApp} />}
          <NetworkEnrollmentPanel key={enrollmentScope} initialAgent={props.enrollmentAgent} scope={routeNetworkId ?? undefined} status={status} openSwarm={() => props.onNavigate("/swarm")} />
        </div> : null}
    {activeTab === 'agents' && rosterState === 'failed' && <p role="status">Guard could not read the live agent roster.</p>}
    {activeTab === 'agents' && (!routeNetworkId || selectedNetwork) ? <section className="rounded-2xl border border-brand-dark/10 bg-white p-6" aria-live="polite"><div className="rounded-xl border border-dashed border-slate-300 p-4"><div className="flex items-center justify-between gap-3"><div><p className="font-medium text-brand-dark">Advanced · Pair by public key</p><p className="mt-1 text-xs text-slate-500">Use this for an external agent with its own keys. This only adds a local identity record. Keep private keys with the agent.</p></div><ActionButton variant="quiet" disabled={pairing} onClick={() => setRegistering((value) => !value)}>{registering ? 'Close' : 'Pair manually'}</ActionButton></div>{registering ? <fieldset disabled={pairing} className="mt-4 grid min-w-0 gap-3 sm:grid-cols-2">
      <label className="grid gap-2 text-sm sm:col-span-2">Destination Network
        <select disabled={!!routeNetworkId} className="min-h-11 min-w-0 rounded-lg border px-3" value={registrationNetwork?.network_id ?? ""}
          onChange={event => setDestination(event.target.value)}>
          <option value="">Choose a Network</option>
          {localNetworks.map(network => <option key={network.network_id} value={network.network_id}>
            {network.display_name} · {network.network_id}
          </option>)}
        </select>
      </label>
      <input aria-label="Agent id" placeholder="Agent id" value={agentForm.agent_id} onChange={(event) => setAgentForm((form) => ({ ...form, agent_id: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><input aria-label="Display name" placeholder="Display name" value={agentForm.display_name} onChange={(event) => setAgentForm((form) => ({ ...form, display_name: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><input aria-label="Provider" placeholder="Provider" value={agentForm.provider} onChange={(event) => setAgentForm((form) => ({ ...form, provider: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><input aria-label="Fingerprint sha256" placeholder="Fingerprint SHA-256" value={agentForm.fingerprint_sha256} onChange={(event) => setAgentForm((form) => ({ ...form, fingerprint_sha256: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><input aria-label="Capability digest" placeholder="Capability digest" value={agentForm.capability_digest} onChange={(event) => setAgentForm((form) => ({ ...form, capability_digest: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><input aria-label="Public key" placeholder="Public key, base64url" value={agentForm.public_key} onChange={(event) => setAgentForm((form) => ({ ...form, public_key: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><div className="sm:col-span-2 flex justify-end"><ActionButton disabled={!canRegister || Object.values(agentForm).some((value) => !value.trim())} onClick={pairAgent}>{pairing ? "Registering…" : "Register securely"}</ActionButton></div></fieldset> : null}</div><div className="mt-4 space-y-3">{rosterState === 'loading' ? <p role="status">Loading registered runtimes…</p> : rosterState !== 'ready' ? null : roster.length === 0 ? <p className="text-sm text-slate-500">{routeNetworkId ? "No registered agents in this Network." : "No runtimes are registered on this device."}</p> : roster.map((agent) => <div key={agent.agent_id} className="rounded-xl border border-slate-200 p-4"><div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between"><div><p className="font-medium text-brand-dark">{agent.display_name}</p><p className="mt-1 text-xs text-slate-500">{agent.provider} · fingerprint {agent.fingerprint_prefix}… · {agent.capability_state} capability</p><Badge tone={agent.state === 'paired' ? 'success' : agent.state === 'revoked' ? 'info' : 'warning'}>{agent.state}</Badge></div><div className="flex gap-2">{agent.state === 'pending_pairing' ? <span className="text-xs text-slate-500">Compare the full fingerprint locally before approval.</span> : null}{agent.state === 'paused' ? <span className="text-xs text-slate-500">Resume requires full fingerprint confirmation.</span> : agent.state !== 'revoked' ? <ActionButton variant="quiet" onClick={() => void changeAgent(agent.agent_id, 'pause')}>Pause</ActionButton> : null}{agent.state !== 'revoked' ? <ActionButton variant="quiet" onClick={() => void changeAgent(agent.agent_id, 'revoke')}>Revoke</ActionButton> : null}</div></div></div>)}</div></section> : null}
    {activeTab === 'audit' ? <section className="rounded-2xl border border-brand-dark/10 bg-white p-6" aria-live="polite"><div className="space-y-3">{audit.length === 0 ? <p className="text-sm text-slate-500">No local Network audit events yet.</p> : audit.map((event) => <div key={event.event_id} className="rounded-xl border border-slate-200 p-4"><p className="font-medium text-brand-dark">{event.action} · {event.outcome}</p><p className="mt-1 text-xs text-slate-500">Target digest {event.target_digest.slice(0, 12)}… · {event.at}</p></div>)}</div>{recovery?.required ? <div className="mt-5 rounded-xl border border-amber-200 bg-amber-50 p-4"><p className="font-medium text-amber-900">Local Network recovery is required.</p><p className="mt-1 text-sm text-amber-800">Verify the encrypted state before resuming member activity.</p><ActionButton variant="quiet" onClick={() => void acknowledgeAgentNetworkRecovery().then(value => { collectionRequests.current.recovery++; setRecovery(value); refreshNetworkStatus(); })}>Acknowledge recovery</ActionButton></div> : null}</section> : null}
    {!firstUse && !showMembershipFirst && membership}
  </div>;
}
