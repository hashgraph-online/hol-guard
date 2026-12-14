import { useState } from "react";
import { HiMiniCommandLine, HiMiniComputerDesktop } from "react-icons/hi2";
import type { AgentNetworkAgent } from "./guard-api";

function pairingLabel(agent: AgentNetworkAgent) {
  if (agent.state === "paused") return "Paused";
  if (agent.state === "paired" && agent.capability_state === "verified") return "Paired · capabilities verified";
  return "Verification pending";
}

function Connection({ agent }: { agent: AgentNetworkAgent }) {
  const paired = agent.state === "paired" && agent.capability_state === "verified";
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
      <bdi className="col-start-3 row-start-1 break-all">{agent.display_name}</bdi>
    </div>
    <p className="relative mt-2 break-all text-sm text-slate-700">{agent.provider} · {agent.agent_id} · {agent.fingerprint_prefix}</p>
  </div>;
}

export function NetworkSwarm({ agents, loading, unavailable }: {
  agents: AgentNetworkAgent[]; loading: boolean; unavailable: boolean;
}) {
  const [selected, select] = useState("");
  const [list, setList] = useState(false);
  const [query, setQuery] = useState("");
  if (unavailable) return <p role="status">Agent records unavailable. Check recovery and reconnect.</p>;
  if (loading) return <p role="status">Checking agents…</p>;
  const members = agents.filter(agent => agent.state !== "revoked");
  if (!members.length) return <p role="status">No agents paired or pending in this Network. Open Agents to add one.</p>;
  const current = members.find(agent => agent.agent_id === selected) ?? members[0];
  if (!current) return null;
  const term = query.trim().toLowerCase();
  const results = term ? members.filter(agent =>
    [agent.display_name, agent.agent_id, agent.provider].some(field => field.toLowerCase().includes(term))) : members;
  return <>
    <div className="flex flex-wrap gap-3 text-sm text-brand-dark">
      <label className="min-w-0 flex-1 font-semibold">Inspect agent
        <select className="mt-1 block min-h-11 w-full rounded-lg border border-slate-400 px-2 font-normal"
          value={current.agent_id} onChange={event => select(event.target.value)}>
          {members.map(agent => <option key={agent.agent_id} value={agent.agent_id}>{agent.display_name} · {agent.agent_id}</option>)}
        </select>
      </label>
      <label className="font-semibold">View
        <select className="mt-1 block min-h-11 rounded-lg border border-slate-400 px-2 font-normal"
          value={list ? "list" : "map"} onChange={event => setList(event.target.value === "list")}>
          <option value="map">Map</option><option value="list">List</option>
        </select>
      </label>
    </div>
    {list ? <>
      <label className="block font-semibold text-sm text-brand-dark">Search this Network
        <input type="search" autoComplete="off" spellCheck={false} value={query} placeholder="Name, provider or agent ID"
          className="mt-1 block min-h-11 w-full rounded-lg border border-slate-400 px-3 font-normal"
          onChange={event => setQuery(event.target.value)} />
      </label>
      <p role="status" className="text-sm text-slate-700">{results.length} of {members.length} shown</p>
      <ul className="max-h-96 divide-y divide-slate-200 overflow-auto" aria-label="Network agents">
      {results.map(agent => <li key={agent.agent_id} className="break-all">
        <button type="button" className="w-full rounded-lg px-3 py-3 text-left text-sm aria-pressed:bg-blue-50"
          aria-pressed={current.agent_id === agent.agent_id} onClick={() => select(agent.agent_id)}>
          <strong>{agent.display_name}</strong> · {pairingLabel(agent)}
          <span className="block text-slate-700">{agent.provider} · {agent.agent_id} · {agent.fingerprint_prefix}</span>
        </button>
      </li>)}
      </ul>
    </> : <Connection agent={current} />}
    <details key={current.agent_id} className="text-sm text-brand-dark">
      <summary className="cursor-pointer break-all font-semibold">Pairing details for {current.display_name} · {current.agent_id}</summary>
      <dl className="mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 break-all">
        <dt>Provider</dt><dd>{current.provider}</dd>
        <dt>Key prefix</dt><dd>{current.fingerprint_prefix}</dd>
        <dt>Capabilities</dt><dd>{current.capability_state === "verified" ? "Verified" : "Pending"}</dd>
      </dl>
      <p className="mt-3 text-slate-700">A prefix helps identify a record. Compare the full fingerprint before trusting an agent.</p>
    </details>
  </>;
}
