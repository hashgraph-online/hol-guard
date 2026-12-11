import { createRef, useCallback, useEffect, useMemo, useRef, useState } from "react";
import QRCode from "react-qr-code";
import { HiMiniBeaker, HiMiniLockClosed, HiMiniShieldCheck } from "react-icons/hi2";
import { ActionButton, Badge, EmptyState, SectionLabel } from "./approval-center-primitives";
import { acknowledgeAgentNetworkRecovery, createAgentNetwork, fetchAgentNetworkAgents, fetchAgentNetworkAudit, fetchAgentNetworkContextProposals, fetchAgentNetworkRecovery, fetchAgentNetworkStatus, fetchAgentNetworkWork, registerAgentNetworkAgent, updateAgentNetworkAgent, updateAgentNetworkWork, type AgentNetworkAgent, type AgentNetworkAuditRecord, type AgentNetworkContextProposal, type AgentNetworkLocalStatus, type AgentNetworkRecovery, type AgentNetworkWorkItem } from "./guard-api";
import { NetworkContextPanel } from "./network-context-panel";
import { NetworkEnrollmentPanel } from "./network-enrollment";
import { NetworkInvitePanel, NetworkJoinPanel, NetworkMembershipUpdateHistory, NetworkMembershipUpdatePanel } from "./network-pairing";
import { WorkspacePageHeader } from "./workspace-page-header";

export function NetworkWorkspace(props: { alphaEligible: boolean; enabled: boolean; route?: string; onNavigate: (path: string) => void }) {
  const [status, setStatus] = useState<AgentNetworkLocalStatus | null>(null);
  // React detaches the previous route's ref without resetting the create draft.
  const workspace = useMemo(() => createRef<HTMLDivElement>(), [props.route, props.alphaEligible, props.enabled]);
  const [name, setName] = useState("My Agent Network");
  const [open, setOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [statusUnavailable, setStatusUnavailable] = useState(false);
  const [proposals, setProposals] = useState<AgentNetworkContextProposal[]>([]);
  const [workItems, setWorkItems] = useState<AgentNetworkWorkItem[]>([]);
  const [agents, setAgents] = useState<AgentNetworkAgent[]>([]);
  const [audit, setAudit] = useState<AgentNetworkAuditRecord[]>([]);
  const [recovery, setRecovery] = useState<AgentNetworkRecovery | null>(null);
  const collectionRequests = useRef({ status: 0, proposals: 0, agents: 0, audit: 0, recovery: 0, work: 0 });
  const readingProposals = useRef(false);
  const [registering, setRegistering] = useState(false);
  const [agentForm, setAgentForm] = useState({ agent_id: "", display_name: "", provider: "api", fingerprint_sha256: "", capability_digest: "", public_key: "" });
  const [activeTab, setActiveTab] = useState<'activity' | 'agents' | 'context' | 'work' | 'policies' | 'audit'>('activity');
  const route = props.route ?? '/networks';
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
  const selectedNetwork = localNetworks.find((network) => network.network_id === routeNetworkId);

  const refreshNetworkStatus = useCallback(() => {
    const request = ++collectionRequests.current.status;
    setStatusUnavailable(false);
    void fetchAgentNetworkStatus().then((value) => {
      if (request === collectionRequests.current.status) setStatus(value);
    }).catch(() => {
      if (request === collectionRequests.current.status) setStatusUnavailable(true);
    });
  }, []);

  function openNetwork(networkId: string) {
    // A create or join may finish after the user left this scope or disabled it.
    if (!workspace.current) return;
    props.onNavigate(`/networks/${encodeURIComponent(networkId)}`);
  }

  async function createNetwork() {
    if (creating || !name.trim()) return;
    setCreating(true);
    setMessage(null);
    try {
      const displayName = name.trim();
      const created = await createAgentNetwork(displayName);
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
      setOpen(false);
      openNetwork(created.network_id);
    } catch {
      setMessage("Guard could not create the Network. Check the name and try again.");
    } finally {
      setCreating(false);
    }
  }
  useEffect(() => {
    if (!props.alphaEligible || !props.enabled) return;
    refreshNetworkStatus();
  }, [props.alphaEligible, props.enabled, refreshNetworkStatus, route]);
  const refreshNetworkContext = useCallback(function refreshProposals() {
    if (readingProposals.current) return;
    readingProposals.current = true;
    const generation = collectionRequests.current.proposals;
    const readError = "Guard could not read quarantined context.";
    void fetchAgentNetworkContextProposals().then((response) => {
      if (generation !== collectionRequests.current.proposals) return;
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
  function confirmContextReview(id: string, state: AgentNetworkContextProposal["state"]) {
    setProposals((items) => items.map((item) => item.package.package_id === id ? { ...item, state } : item));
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
    if (!props.alphaEligible || !props.enabled || activeTab !== 'agents') return;
    const request = ++collectionRequests.current.agents;
    void fetchAgentNetworkAgents().then((response) => { if (request === collectionRequests.current.agents) setAgents(response.items); }).catch(() => setMessage("Guard could not read the live agent roster."));
  }, [activeTab, props.alphaEligible, props.enabled]);
  useEffect(() => {
    if (!props.alphaEligible || !props.enabled || activeTab !== 'audit') return;
    const request = ++collectionRequests.current.audit;
    void fetchAgentNetworkAudit().then((response) => { if (request === collectionRequests.current.audit) setAudit(response.items); }).catch(() => setMessage("Guard could not read local Network audit."));
  }, [activeTab, props.alphaEligible, props.enabled]);
  useEffect(() => {
    if (!props.alphaEligible || !props.enabled) return;
    const request = ++collectionRequests.current.recovery;
    void fetchAgentNetworkRecovery().then((value) => { if (request === collectionRequests.current.recovery) setRecovery(value); }).catch(() => setMessage("Guard could not read Network recovery state."));
  }, [props.alphaEligible, props.enabled]);
  useEffect(() => {
    if (!props.alphaEligible || !props.enabled || activeTab !== 'work') return;
    const request = ++collectionRequests.current.work;
    void fetchAgentNetworkWork().then((response) => { if (request === collectionRequests.current.work) setWorkItems(response.items); }).catch(() => setMessage("Guard could not read delegated work."));
  }, [activeTab, props.alphaEligible, props.enabled]);
  if (!props.alphaEligible || !props.enabled) return <EmptyState title={props.alphaEligible ? "Enable Agent Networks in Settings" : "Networks are unavailable in this build"} body={props.alphaEligible ? "Open Settings → Experimental features to opt in. Guard keeps the feature idle until you enable it." : "Networks are available only in an eligible Guard alpha release. Stable builds cannot discover or enable this feature."} tone="teach" action={props.alphaEligible ? <ActionButton onClick={() => props.onNavigate("/settings?section=experimental")}>Open Experimental features</ActionButton> : undefined} />;
  const tabs = [
    ['activity', 'Activity'], ['agents', 'Agents'], ['context', 'Context'],
    ['work', 'Work'], ['policies', 'Policies'], ['audit', 'Audit'],
  ] as const;
  return <div ref={workspace} className="space-y-8 pb-12">
    <WorkspacePageHeader eyebrow="Alpha feature" title={route === '/networks/new' ? 'Create a Network' : route === '/networks/join' ? 'Join a Network' : routeNetworkId ? 'Network workspace' : 'Networks'} description={route === '/networks/join' ? 'Verify the invite and every member fingerprint before encrypted collaboration starts.' : routeNetworkId ? `Network ${routeNetworkId} · local keys only` : 'A local trust boundary for encrypted agent collaboration.'} actions={<Badge tone="warning"><HiMiniBeaker aria-hidden="true" />Alpha</Badge>} />
    <section className="rounded-2xl bg-gradient-to-br from-brand-dark via-[#4b4f88] to-brand-blue p-6 text-white shadow-sm sm:p-8"><div className="flex items-center gap-4"><HiMiniLockClosed className="h-8 w-8" aria-hidden="true" /><div><Badge tone="info">Endpoint encrypted</Badge><h2 className="mt-3 text-2xl font-semibold">Build a trusted space for agents.</h2><p className="mt-2 max-w-2xl text-sm leading-6 text-white/75">Guard holds the keys and approvals locally. The broker routes encrypted envelopes and reports delivery metadata without reading conversations.</p></div></div></section>
    <div className="grid gap-6 lg:grid-cols-3">{[[HiMiniShieldCheck, "Secure Guard", "Create or unlock the device identity that protects local Network keys."], [HiMiniLockClosed, "Pair an agent", "Register a runtime and verify its fingerprint before it joins."], [HiMiniBeaker, "Create or join", "Review membership policy and send a verified encrypted ping."]].map(([Icon, title, body]) => <section key={title as string} className="rounded-2xl border border-brand-dark/10 bg-white p-6"><Icon className="h-7 w-7 text-brand-blue" aria-hidden="true" /><SectionLabel>Network step</SectionLabel><h2 className="mt-2 text-xl font-semibold text-brand-dark">{title as string}</h2><p className="mt-2 text-sm leading-6 text-slate-500">{body as string}</p></section>)}</div>
    <nav className="flex gap-2 overflow-x-auto border-b border-slate-200" aria-label="Network sections">{tabs.map(([value, label]) => <button key={value} type="button" onClick={() => { setActiveTab(value); if (value === 'context') refreshNetworkStatus(); }} className={`min-h-11 whitespace-nowrap border-b-2 px-3 text-sm font-medium ${activeTab === value ? 'border-brand-blue text-brand-blue' : 'border-transparent text-slate-500'}`} aria-current={activeTab === value ? 'page' : undefined}>{label}</button>)}</nav>
    <section className="rounded-2xl border border-brand-dark/10 bg-white p-6"><SectionLabel>{tabs.find(([value]) => value === activeTab)?.[1] ?? 'Activity'}</SectionLabel><h2 className="mt-2 text-xl font-semibold text-brand-dark">{activeTab === 'activity' ? 'Encrypted activity, at a glance' : activeTab === 'agents' ? 'Members and trust' : activeTab === 'context' ? 'Quarantined context proposals' : activeTab === 'work' ? 'Bounded delegation' : activeTab === 'policies' ? 'Admission policy' : 'Local audit'}</h2><p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500">{activeTab === 'activity' ? 'Accepted, delivered, decrypted, displayed, and acknowledged remain separate states.' : activeTab === 'agents' ? 'Verify fingerprints and capabilities before an agent can share context.' : activeTab === 'context' ? 'Review packages from verified Network members before keeping them in CIGAR.' : activeTab === 'work' ? 'Every Plan or Run has a capability pack, budget, deadline, pause, and stop control.' : activeTab === 'policies' ? 'Choose who may join, what may be shared, and which actions require approval.' : 'Receipts contain decisions and digests without conversation content.'}</p>{activeTab === 'context' && selectedNetwork ? <NetworkContextPanel key={selectedNetwork.network_id} proposals={proposals} networkId={selectedNetwork.network_id} recipients={selectedNetwork.context_recipients ?? []} pendingSends={selectedNetwork.pending_context_sends} onOutboxChange={refreshNetworkStatus} onRefresh={refreshAfterContextReview} onUpdate={confirmContextReview} /> : null}{activeTab === 'work' ? <div className="mt-5 space-y-3">{workItems.length === 0 ? <p className="text-sm text-slate-500">No delegated work has been requested.</p> : workItems.map((work) => <div key={work.work_id} className="rounded-xl border border-slate-200 p-4"><div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between"><div><p className="font-medium text-brand-dark">{work.work_id}</p><p className="mt-1 text-xs text-slate-500">{work.mode} · budget {work.budget_units} · deadline {work.deadline_at}</p><Badge tone={work.state === 'completed' ? 'success' : work.state === 'awaiting_approval' ? 'warning' : 'info'}>{work.state}</Badge></div>{work.state === 'awaiting_approval' ? <ActionButton variant="quiet" onClick={() => void updateAgentNetworkWork(work.work_id, 'cancel').then(() => setWorkItems((items) => items.map((item) => item.work_id === work.work_id ? { ...item, state: 'canceled' } : item)))}>Cancel</ActionButton> : null}</div></div>)}</div> : null}</section>
    {activeTab === 'agents' ? <section className="rounded-2xl border border-brand-dark/10 bg-white p-6" aria-live="polite"><div className="rounded-xl border border-dashed border-slate-300 p-4"><div className="flex items-center justify-between gap-3"><div><p className="font-medium text-brand-dark">Register a local agent</p><p className="mt-1 text-xs text-slate-500">Only public identity metadata enters this local roster. Private keys stay with the agent.</p></div><ActionButton variant="quiet" onClick={() => setRegistering((value) => !value)}>{registering ? 'Close' : 'Register'}</ActionButton></div>{registering ? <div className="mt-4 grid gap-3 sm:grid-cols-2"><input aria-label="Agent id" placeholder="Agent id" value={agentForm.agent_id} onChange={(event) => setAgentForm((form) => ({ ...form, agent_id: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><input aria-label="Display name" placeholder="Display name" value={agentForm.display_name} onChange={(event) => setAgentForm((form) => ({ ...form, display_name: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><input aria-label="Provider" placeholder="Provider" value={agentForm.provider} onChange={(event) => setAgentForm((form) => ({ ...form, provider: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><input aria-label="Fingerprint sha256" placeholder="Fingerprint SHA-256" value={agentForm.fingerprint_sha256} onChange={(event) => setAgentForm((form) => ({ ...form, fingerprint_sha256: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><input aria-label="Capability digest" placeholder="Capability digest" value={agentForm.capability_digest} onChange={(event) => setAgentForm((form) => ({ ...form, capability_digest: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><input aria-label="Public key" placeholder="Public key, base64url" value={agentForm.public_key} onChange={(event) => setAgentForm((form) => ({ ...form, public_key: event.target.value }))} className="rounded-lg border px-3 py-2 text-sm" /><div className="sm:col-span-2 flex justify-end"><ActionButton disabled={!routeNetworkId || Object.values(agentForm).some((value) => !value.trim())} onClick={() => void registerAgentNetworkAgent({ ...agentForm, network_id: routeNetworkId ?? '' }).then(() => { setRegistering(false); setMessage('Agent registered. Compare the full fingerprint before verifying it.'); return fetchAgentNetworkAgents(); }).then((response) => setAgents(response.items)).catch(() => setMessage('Guard rejected the agent registration. Check every digest and public key.'))}>Register securely</ActionButton></div></div> : null}</div><div className="mt-4 space-y-3">{agents.length === 0 ? <p className="text-sm text-slate-500">No runtimes are registered for this Network.</p> : agents.map((agent) => <div key={agent.agent_id} className="rounded-xl border border-slate-200 p-4"><div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between"><div><p className="font-medium text-brand-dark">{agent.display_name}</p><p className="mt-1 text-xs text-slate-500">{agent.provider} · fingerprint {agent.fingerprint_prefix}… · {agent.capability_state} capability</p><Badge tone={agent.state === 'paired' ? 'success' : agent.state === 'revoked' ? 'info' : 'warning'}>{agent.state}</Badge></div><div className="flex gap-2">{agent.state === 'pending_pairing' ? <span className="text-xs text-slate-500">Compare the full fingerprint locally before approval.</span> : null}{agent.state === 'paused' ? <span className="text-xs text-slate-500">Resume requires full fingerprint confirmation.</span> : agent.state !== 'revoked' ? <ActionButton variant="quiet" onClick={() => void updateAgentNetworkAgent(agent.agent_id, 'pause').then(() => setAgents((items) => items.map((item) => item.agent_id === agent.agent_id ? { ...item, state: 'paused' } : item)))}>Pause</ActionButton> : null}{agent.state !== 'revoked' ? <ActionButton variant="quiet" onClick={() => void updateAgentNetworkAgent(agent.agent_id, 'revoke').then(() => setAgents((items) => items.map((item) => item.agent_id === agent.agent_id ? { ...item, state: 'revoked' } : item)))}>Revoke</ActionButton> : null}</div></div></div>)}</div></section> : null}
    {activeTab === 'audit' ? <section className="rounded-2xl border border-brand-dark/10 bg-white p-6" aria-live="polite"><div className="space-y-3">{audit.length === 0 ? <p className="text-sm text-slate-500">No local Network audit events yet.</p> : audit.map((event) => <div key={event.event_id} className="rounded-xl border border-slate-200 p-4"><p className="font-medium text-brand-dark">{event.action} · {event.outcome}</p><p className="mt-1 text-xs text-slate-500">Target digest {event.target_digest.slice(0, 12)}… · {event.at}</p></div>)}</div>{recovery?.required ? <div className="mt-5 rounded-xl border border-amber-200 bg-amber-50 p-4"><p className="font-medium text-amber-900">Local Network recovery is required.</p><p className="mt-1 text-sm text-amber-800">Verify the encrypted state before resuming member activity.</p><ActionButton variant="quiet" onClick={() => void acknowledgeAgentNetworkRecovery().then(setRecovery)}>Acknowledge recovery</ActionButton></div> : null}</section> : null}
    {activeTab === 'agents' ? <NetworkEnrollmentPanel /> : null}
    <section className="rounded-2xl border border-brand-dark/10 bg-surface-1 p-6 sm:p-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-brand-dark">
            {route === "/networks/join" ? "Join a Network" : selectedNetwork?.display_name ?? "Your Networks"}
          </h2>
          {route === "/networks" ? (
            <p className="mt-2 text-sm text-brand-dark/80">Create a private space or connect to one you’ve been invited to.</p>
          ) : null}
        </div>
        {(routeNetworkId || route === "/networks/join") && (
          <ActionButton variant="quiet" onClick={() => props.onNavigate("/networks")}>All Networks</ActionButton>
        )}
        {!routeNetworkId && route === "/networks" && (
          <div className="flex flex-wrap gap-2">
            <ActionButton variant="quiet" onClick={() => props.onNavigate("/networks/join")}>Join a Network</ActionButton>
            <ActionButton onClick={() => setOpen(true)}>Create a Network</ActionButton>
          </div>
        )}
      </div>
      {route === "/networks/join" ? <NetworkJoinPanel onJoined={openNetwork} /> : null}
      {route === "/networks" && localNetworks.length > 0 ? (
        <ul aria-label="Local Networks" className="mt-5 divide-y divide-brand-dark/15 border-y border-brand-dark/15">
          {localNetworks.map((network) => (
            <li key={network.network_id} className="py-2">
              <ActionButton variant="quiet" onClick={() => openNetwork(network.network_id)}>{network.display_name}</ActionButton>
            </li>
          ))}
        </ul>
      ) : null}
      {selectedNetwork?.can_invite ? (
        <>
          <NetworkInvitePanel key={selectedNetwork.network_id} networkId={selectedNetwork.network_id} />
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
      {(open && route === "/networks") || route === "/networks/new" ? (
        <form className="mt-5 border-t border-brand-dark/15 pt-5" onSubmit={(event) => {
          event.preventDefault();
          void createNetwork();
        }}>
          <label className="block text-sm font-semibold text-brand-dark" htmlFor="network-name">Network name</label>
          <input id="network-name" value={name} maxLength={120}
            onChange={(event) => setName(event.target.value)} disabled={creating}
            className="mt-2 w-full max-w-md rounded-lg border border-brand-dark/25 bg-white px-3 py-2 text-brand-dark" autoFocus />
          <div className="mt-4 flex flex-wrap gap-3">
            <ActionButton variant="quiet" disabled={creating} onClick={() => {
              setOpen(false);
              if (route === "/networks/new") props.onNavigate("/networks");
            }}>Cancel</ActionButton>
            <ActionButton type="submit" disabled={creating || !name.trim()}>
              {creating ? "Creating Network…" : "Create Network"}
            </ActionButton>
          </div>
        </form>
      ) : null}
      {message ? <p className="mt-4 text-sm text-brand-dark" role="status">{message}</p> : null}
      {statusUnavailable ? (
        <div className="mt-4 flex flex-wrap items-center gap-2 text-sm text-brand-dark">
          <p role="status">Guard could not refresh local Networks.</p>
          <ActionButton variant="outline" onClick={refreshNetworkStatus}>Retry</ActionButton>
        </div>
      ) : null}
    </section>
  </div>;
}
