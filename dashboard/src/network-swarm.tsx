import { useState } from "react";
import { HiMiniCommandLine, HiMiniComputerDesktop } from "react-icons/hi2";
import type { AgentNetworkAgent, AgentNetworkContextRecipient } from "./guard-api";
import { ambiguousLabels, recipientLabels } from "./network-choice-labels";
import { harnessDisplayName } from "./approval-center-utils";
import { localName } from "./network-app-checks";
import { CloudConfirmation } from "./network-owner-questions";

const providerLabels = new Map([
  ["api", "API"], ["muse", "Muse"], ["grok", "Grok"], ["openclaw", "OpenClaw"], ["dot", "Dot"],
]);

function rosterLabels(members: AgentNetworkAgent[]) {
  const labels = new Map<string, string>();
  for (const agent of members) {
    const provider = agent.state === "local" ? localName(agent.provider, harnessDisplayName(agent.provider)) : providerLabels.get(agent.provider) ?? agent.provider;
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

function Connection({ agent, label }: { agent: AgentNetworkAgent; label: string }) {
  const paired = agent.state === "paired";
  const endpoint = "mx-auto grid size-14 place-items-center rounded-2xl border-2 border-blue-700 bg-white text-2xl text-blue-700 shadow-[0_5px_0_#c9dcff]";
  return <div className="relative rounded-2xl border border-blue-100 bg-blue-50 px-3 py-7 text-center text-brand-dark">
    <div aria-hidden="true" className="pointer-events-none absolute inset-0 bg-[radial-gradient(#b9d0f3_1px,transparent_1px)] bg-size-[16px_16px] opacity-50" />
    <div className="relative grid grid-cols-[minmax(0,1fr)_minmax(3rem,1fr)_minmax(0,1fr)] items-center">
      <span className={endpoint}><HiMiniComputerDesktop aria-hidden="true" /></span>
      <svg aria-hidden="true" className="w-full text-blue-700" viewBox="0 0 180 36" fill="none" stroke="currentColor" strokeWidth="3">
        <path d="M4 18H75M105 18H176" strokeDasharray={paired ? undefined : "5 7"} />
        <circle cx="5" cy="18" r="4" fill="white" /><circle cx="175" cy="18" r="4" fill="white" />
        <path d="M80 17v8m10-18v22m10-18v8" strokeWidth="6" strokeLinecap="round" transform="rotate(-25 90 18)" />
      </svg>
      <span className={endpoint}><HiMiniCommandLine aria-hidden="true" /></span>
    </div>
    <div className="relative mt-4 grid grid-cols-3 items-start text-sm font-semibold">
      <span>This device</span>
      <span className="row-start-2 col-span-3 mt-4 justify-self-center rounded-full bg-white px-3 py-1 text-sm text-blue-900">{pairingLabel(agent)}</span>
      <bdi className="col-start-3 row-start-1 [overflow-wrap:anywhere]">{label}</bdi>
    </div>
  </div>;
}

export function LinkedInboxes({ recipients, open }: {
  recipients: AgentNetworkContextRecipient[];
  open: () => void;
}) {
  const label = recipientLabels(recipients);
  return <section aria-label="Cluster inboxes" className="space-y-2 rounded-xl border border-blue-100 bg-white p-4 text-brand-dark">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="font-semibold">Cluster inboxes</h3>
      <button type="button" className="min-h-11 text-sm font-medium text-blue-700 underline" onClick={open}>Open Shared context</button>
    </div>
    <p className="text-sm text-slate-600">Includes pending invitations. Check Shared context for replies.</p>
    <ul className="divide-y divide-slate-100">
      {recipients.map(r => <li key={r.key_id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
        <bdi className="font-medium [overflow-wrap:anywhere]">{label(r.key_id, r.uaid)}</bdi>
        <span className="text-slate-600">{r.owner_questions ? "Questions and notes" : "Notes"}</span>
        {r.confirmation && <CloudConfirmation resume name={label(r.key_id, r.uaid)} invite={r.confirmation} />}
      </li>)}
    </ul>
  </section>;
}

export function NetworkSwarm({ clusterName, agents, loading, unavailable, canAdd, manageApp, retry, hasInboxes }: {
  hasInboxes?: boolean;
  clusterName: string;
  manageApp?: (app: string) => void; retry?: () => void;
  agents: AgentNetworkAgent[]; loading: boolean; unavailable: boolean; canAdd?: boolean;
}) {
  const [selected, select] = useState("");
  const [list, setList] = useState(false);
  const [query, setQuery] = useState("");
  if (unavailable) return <p role="status">Agent records unavailable. {retry &&
    <button type="button" onClick={retry} className="min-h-11 font-medium text-blue-700 underline">Retry app list</button>}</p>;
  if (loading) return <p role="status">Checking agents…</p>;
  const members = agents.filter(agent => agent.state !== "revoked");
  if (!members.length && hasInboxes) return null;
  // The status can interrupt the focused Overview button's announcement.
  if (!members.length && manageApp) return <h2 className="sr-only">No agents yet</h2>;
  if (!members.length) return <div role="status" aria-atomic="true" className="space-y-2 text-brand-dark">
    <span className="sr-only">{clusterName}. </span>
    <HiMiniComputerDesktop aria-hidden="true" className="hidden size-10 rounded-xl bg-white p-2 text-blue-700 shadow-sm sm:block" />
    <h2 className="text-xl font-semibold">No agents yet</h2>
    <p className="text-sm text-slate-700">{canAdd
      ? "Choose an app on this device to work with your Cluster."
      : "Open Agents to check your setup on this device."}</p>
  </div>;
  const current = members.find(agent => agent.agent_id === selected) ?? members[0];
  if (!current) return null;
  if (manageApp && members.every(agent => agent.state === "local")) return <details className="text-sm text-brand-dark">
    <summary className="cursor-pointer py-3 font-semibold">Manage apps and project access</summary>
    <ul className="grid gap-2 sm:grid-cols-2">
      {members.map(agent => {
        const name = localName(agent.provider, harnessDisplayName(agent.provider));
        return <li key={agent.agent_id}>
          <button type="button" aria-label={"Manage " + name} onClick={() => manageApp(agent.provider)}
            className="flex min-h-14 w-full items-center gap-3 rounded-xl border border-blue-100 bg-white px-4 py-3 text-left text-sm hover:border-blue-500 focus-visible:outline-2 focus-visible:outline-blue-700">
            <bdi className="min-w-0 flex-1 break-words font-semibold text-brand-dark">{name}</bdi>
            <span className="font-medium text-blue-700">Manage</span>
          </button>
        </li>;
      })}
    </ul>
  </details>;
  const labels = rosterLabels(members);
  const label = labels.get(current.agent_id) ?? current.display_name;
  const term = query.trim().toLowerCase();
  const results = term ? members.filter(agent =>
    [labels.get(agent.agent_id) ?? "", agent.agent_id, agent.provider].some(field => field.toLowerCase().includes(term))) : members;
  return <>
    <p className="text-sm text-slate-700">Saved on this device. Guard can’t tell who’s online.</p>
    <div className="flex flex-wrap gap-3 text-sm text-brand-dark">
      {!list && <label className="min-w-0 flex-1 font-semibold">Inspect agent
        <select className="mt-1 block min-h-11 w-full rounded-lg border border-slate-400 px-2 font-normal"
          value={current.agent_id} onChange={event => select(event.target.value)}>
          {members.map(agent => <option key={agent.agent_id} value={agent.agent_id}>{labels.get(agent.agent_id)}</option>)}
        </select>
      </label>}
      <label className="font-semibold">View
        <select className="mt-1 block min-h-11 rounded-lg border border-slate-400 px-2 font-normal"
          value={list ? "list" : "map"} onChange={event => setList(event.target.value === "list")}>
          <option value="map">Map</option><option value="list">List</option>
        </select>
      </label>
    </div>
    {list ? <>
      <label className="block font-semibold text-sm text-brand-dark">Search this Cluster
        <input type="search" autoComplete="off" spellCheck={false} value={query} placeholder="Name, provider or agent ID"
          className="mt-1 block min-h-11 w-full rounded-lg border border-slate-400 px-3 font-normal"
          onChange={event => setQuery(event.target.value)} />
      </label>
      <p role="status" className="text-sm text-slate-700">{results.length} of {members.length} shown</p>
      <ul className="max-h-96 divide-y divide-slate-200 overflow-auto" aria-label="Cluster agents">
      {results.map(agent => <li key={agent.agent_id} className="break-all">
        <button type="button" className="w-full rounded-lg px-3 py-3 text-left text-sm aria-pressed:bg-blue-50"
          aria-pressed={current.agent_id === agent.agent_id} onClick={() => select(agent.agent_id)}>
          <strong><bdi>{labels.get(agent.agent_id)}</bdi></strong>
          <span className="block text-slate-700">{pairingLabel(agent)}</span>
        </button>
      </li>)}
      </ul>
    </> : <Connection agent={current} label={label} />}
    {(!list || results.includes(current)) && (current.state === "local" ? manageApp && <div className="text-sm">
      <button type="button" onClick={() => manageApp(current.provider)} className="min-h-11 font-medium text-blue-700 underline">
        Manage {localName(current.provider, harnessDisplayName(current.provider))}
      </button>
      <p>Choose a project to review notes. Each project needs your permission.</p>
    </div> : <details key={current.agent_id + ":" + current.fingerprint_prefix} className="text-sm text-brand-dark">
      <summary className="cursor-pointer break-all font-semibold">Pairing details for <bdi>{label}</bdi></summary>
      <dl className="mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 break-all">
        <dt>Agent ID</dt><dd>{current.agent_id}</dd>
        <dt>Provider</dt><dd>{current.provider}</dd>
        <dt>Key prefix</dt><dd>{current.fingerprint_prefix}</dd>
      </dl>
      <p className="mt-3 text-slate-700">Capabilities not checked. Pairing confirms the key only. Names and providers are labels.</p>
    </details>)}
  </>;
}
