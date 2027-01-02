import { useState } from "react";
import { HiMiniChevronDown } from "react-icons/hi2";
import { ActionButton } from "./approval-center-primitives";
import type { AgentNetworkAgent, AgentNetworkContextRecipient } from "./guard-api";
import { ambiguousLabels, providerLabel, recipientLabels } from "./network-choice-labels";
import { harnessDisplayName } from "./approval-center-utils";
import { localName } from "./network-app-checks";
import { CloudConfirmation } from "./network-owner-questions";
import { InboxChecks, InboxRecovery } from "./network-profile-devices";

// A short list is quicker to scan than to search.
const searchFrom = 6;

function rosterLabels(members: AgentNetworkAgent[]) {
  const labels = new Map<string, string>();
  for (const agent of members) {
    const provider = agent.state === "local" ? localName(agent.provider, harnessDisplayName(agent.provider)) : providerLabel(agent.provider);
    const label = agent.display_name + " · " + provider;
    labels.set(agent.agent_id, label);
  }
  // Keep lookalikes distinct even when a search hides one of them.
  const ambiguous = ambiguousLabels(labels.values());
  for (const [id, label] of labels) {
    if (ambiguous(label)) labels.set(id, label + " · " + id);
  }
  return labels;
}

function pairingLabel(agent: AgentNetworkAgent) {
  if (agent.state === "local") return "Added on this device";
  if (agent.state === "paused") return "Paused";
  if (agent.state === "paired") return "Key paired";
  return "Verification pending";
}

export function LinkedInboxes({ recipients, open, ask, network }: {
  network?: string;
  recipients: AgentNetworkContextRecipient[];
  open: () => void;
  ask?: (target: AgentNetworkContextRecipient) => void;
}) {
  const label = recipientLabels(recipients);
  return <section aria-label="Cluster inboxes" className="space-y-1 text-brand-dark">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="text-base font-semibold">Cluster inboxes</h3>
      <button type="button" className="min-h-11 text-sm font-medium text-blue-700 underline" onClick={open}>Open Context</button>
    </div>
    <p className="text-sm text-slate-600">Check Context for replies. New agents need to finish joining first.</p>
    <ul className="divide-y divide-brand-dark/10 border-y border-brand-dark/10">
      {recipients.map(r => <li key={r.key_id} className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm">
        <bdi className="font-medium [overflow-wrap:anywhere]">{label(r.key_id, r.uaid)}</bdi>
        {ask && r.owner_questions && r.local_label
          ? <button type="button" className="min-h-11 max-w-full rounded-lg bg-brand-blue px-4 font-medium text-white [overflow-wrap:anywhere] hover:bg-brand-dark"
              onClick={() => ask(r)}>Ask <bdi>{label(r.key_id, r.uaid)}</bdi></button>
          : <span className="text-slate-600">{r.owner_questions && "Questions and "}Notes</span>}
        {r.confirmation && <CloudConfirmation resume name={label(r.key_id, r.uaid)} invite={r.confirmation} />}
        {ask && r.local_label && r.owner_questions
          ? <InboxChecks key={network} network={network} device={r.key_id} />
          : network && r.key_id && <InboxRecovery key={network} network={network} device={r.key_id} />}
      </li>)}
    </ul>
  </section>;
}

function EmptyCluster({ canInvite, projects, announce }: { canInvite?: boolean; projects?: boolean; announce?: string }) {
  return <section aria-labelledby="cluster-empty" className="rounded-2xl bg-surface-1 p-5 text-sm leading-6 text-brand-dark sm:p-6">
    <div role={announce ? "status" : undefined} aria-atomic={announce ? true : undefined}>
      {announce && <span className="sr-only">{announce}. </span>}
      <h2 id="cluster-empty" className="text-lg font-semibold">No agents yet</h2>
      <p className="max-w-2xl text-slate-700">Agents added to this Cluster appear here.</p>
    </div>
    <dl className={"mt-5 grid gap-5 border-t border-brand-dark/10 pt-5" + (canInvite ? " md:grid-cols-2 md:gap-8" : "")}>
      <div>
        <dt className="font-semibold">Work with an agent on this device</dt>
        <dd className="text-slate-700">{projects
          ? "Add an agent, then choose the projects it may use. Its app can stay closed while you do this."
          : "Add an agent, and Guard shows you how to connect it to this Cluster."}</dd>
      </div>
      {canInvite && <div>
        <dt className="font-semibold">Bring in a teammate or another computer</dt>
        <dd className="text-slate-700">Invite someone to copy the join steps. They send you a request, and you review it before they join.</dd>
      </div>}
    </dl>
  </section>;
}

export function NetworkSwarm({ clusterName, agents, loading, unavailable, canAdd, canInvite, manageApp, retry, hasInboxes }: {
  hasInboxes?: boolean; canInvite?: boolean;
  clusterName: string;
  manageApp?: (app: string) => void; retry?: () => void;
  agents: AgentNetworkAgent[]; loading: boolean; unavailable: boolean; canAdd?: boolean;
}) {
  const [query, setQuery] = useState("");
  if (unavailable) return <p role="status">Agent records unavailable. {retry &&
    <button type="button" onClick={retry} className="min-h-11 font-medium text-blue-700 underline">Retry app list</button>}</p>;
  if (loading) return <p role="status">Checking agents…</p>;
  const members = agents.filter(agent => agent.state !== "revoked");
  if (!members.length && hasInboxes) return null;
  // No live region: it can interrupt the focused Overview button's announcement.
  if (!members.length && manageApp) return <EmptyCluster projects canInvite={canInvite} />;
  if (!members.length && canAdd) return <EmptyCluster canInvite={canInvite} announce={clusterName} />;
  if (!members.length) return <div role="status" aria-atomic="true" className="space-y-1 text-brand-dark">
    <span className="sr-only">{clusterName}. </span>
    <h2 className="text-base font-semibold">No agents yet</h2>
    <p className="text-sm text-slate-700">Open Agents to check your setup on this device.</p>
  </div>;
  const labels = rosterLabels(members);
  const term = query.trim().toLowerCase();
  const results = term ? members.filter(agent =>
    [labels.get(agent.agent_id) ?? "", agent.agent_id, agent.provider].some(field => field.toLowerCase().includes(term))) : members;
  return <section aria-label="Agents in this Cluster" className="space-y-3 text-brand-dark">
    <div>
      <h3 className="text-base font-semibold">Agents</h3>
      <p className="text-sm leading-6 text-slate-600">Saved on this device. Guard can’t tell who’s online.</p>
    </div>
    {(members.length > searchFrom || query) && <>
      <label className="block max-w-md text-sm font-medium">Search this Cluster
        <input type="search" autoComplete="off" spellCheck={false} value={query} placeholder="Name, provider or agent ID"
          className="mt-1 block min-h-11 w-full rounded-lg border border-brand-dark/25 bg-white px-3 text-base font-normal sm:text-sm"
          onChange={event => setQuery(event.target.value)} />
      </label>
      <p role="status" className="text-sm text-slate-600">{results.length} of {members.length} shown</p>
    </>}
    <ul aria-label="Cluster agents" className="divide-y divide-brand-dark/10 border-y border-brand-dark/10">
      {results.map(agent => <li key={agent.agent_id + ":" + agent.fingerprint_prefix}>
        <RosterRow agent={agent} label={labels.get(agent.agent_id) ?? agent.display_name} manageApp={manageApp} />
      </li>)}
    </ul>
  </section>;
}

function RosterRow({ agent, label, manageApp }: {
  agent: AgentNetworkAgent; label: string; manageApp?: (app: string) => void;
}) {
  const state = <span className="shrink-0 text-sm text-slate-600">{pairingLabel(agent)}</span>;
  if (agent.state === "local") {
    const name = localName(agent.provider, harnessDisplayName(agent.provider));
    return <div className="flex min-h-14 flex-wrap items-center gap-x-4 gap-y-1 py-2 text-sm">
      <bdi className="min-w-0 flex-1 font-semibold [overflow-wrap:anywhere]">{manageApp ? name : label}</bdi>
      {state}
      {manageApp && <ActionButton variant="outline" aria-label={"Manage " + name} onClick={() => manageApp(agent.provider)}>Manage</ActionButton>}
    </div>;
  }
  return <details className="group text-sm">
    <summary aria-label={`Pairing details for ${label}. ${pairingLabel(agent)}`}
      className="flex min-h-14 cursor-pointer list-none items-center gap-4 py-2 focus-visible:outline-2 focus-visible:outline-brand-blue [&::-webkit-details-marker]:hidden">
      <bdi className="min-w-0 flex-1 font-semibold [overflow-wrap:anywhere]">{label}</bdi>
      {state}
      <HiMiniChevronDown aria-hidden="true" className="size-5 shrink-0 text-slate-400 transition-transform duration-150 group-open:rotate-180 motion-reduce:transition-none" />
    </summary>
    <div className="space-y-3 pb-4">
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 [overflow-wrap:anywhere]">
        <dt className="text-slate-600">Agent ID</dt><dd>{agent.agent_id}</dd>
        <dt className="text-slate-600">Provider</dt><dd>{agent.provider}</dd>
        <dt className="text-slate-600">Key prefix</dt><dd>{agent.fingerprint_prefix}</dd>
      </dl>
      <p className="max-w-2xl leading-6 text-slate-600">Capabilities not checked. Pairing confirms the key only. Names and providers are labels.</p>
    </div>
  </details>;
}
