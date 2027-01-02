import { lazy, Suspense, useEffect, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import type { ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import type { AgentNetworkContextRecipient } from "./guard-api";
import { destination, name, type Thread } from "./network-thread-transcript";
import type { Recipient } from "./network-thread-recipients";
import { PeerPermission } from "./network-peer-permission";
import { AppInboxPermission } from "./network-app-inbox-permission";
import { ambiguousLabels } from "./network-choice-labels";

type Address = { key_id: string; uaid: string; local_label: string };
const ProjectSetup = lazy(() => import("./network-project-setup"));

type Setup = { settings: () => void; refresh: () => void; loaded: boolean; reread: () => void };

function ProjectChoice({ label, senders, selected, onChange }: {
  label: string; senders: ContextWorkspaceScope[]; selected?: ContextWorkspaceScope; onChange: (scope: string) => void;
}) {
  if (!senders.length) return null;
  if (selected && senders.length === 1) return <p>{label} <bdi className="break-all">{selected.workspace}</bdi></p>;
  return <label className="block">{label}
    <select className="mt-1 block w-full rounded-lg border bg-white p-2"
      value={selected?.scope_id ?? ""} onChange={e => onChange(e.target.value)}>
      <option value="">Choose a project</option>
      {senders.map(p => <option key={p.scope_id} value={p.scope_id}>{p.workspace}</option>)}
    </select>
  </label>;
}

// Permission changes must never change a draft's recipients or project.
function DirectQuestions({ options, senders, network, epoch, setup, scope }: {
  options: Address[]; senders: ContextWorkspaceScope[]; network: string;
  epoch?: number | null; setup: Setup; scope: string;
}) {
  const [picked, setPicked] = useState<Address[]>();
  const [project, setProject] = useState<string>();
  // Access can arrive after opening. Pin the initial choice so another
  // project appearing later cannot replace it or dismiss a review.
  const sole = setup.loaded && senders.length === 1 ? senders[0].scope_id : undefined;
  useEffect(() => {
    if (picked && sole && project === undefined) setProject(sole);
  }, [picked, sole, project]);
  const pair = options.filter(r => picked?.some(p => p.key_id === r.key_id && p.uaid === r.uaid && p.local_label === r.local_label));
  const selected = senders.find(p => p.scope_id === project);
  const key = JSON.stringify([scope, pair, selected?.scope_id]);
  function open() {
    if (picked) return;
    setPicked(options.length === 2 ? options : []);
  }
  return <details className="min-w-0 rounded-xl border border-slate-200 px-3 text-sm text-brand-dark"
    onToggle={e => { if (e.currentTarget.open) open(); }}>
    <summary className="cursor-pointer break-words py-3 font-medium">Let {options.length === 2
      ? <><bdi>{options[0].local_label}</bdi> and <bdi>{options[1].local_label}</bdi></>
      : "two agents"} ask each other</summary>
    {picked && <div className="space-y-3 pb-3">
      {(options.length > 2 || pair.length < 2) && <fieldset>
        <legend>Choose two agents</legend>
        {options.map(r => <label key={r.key_id} className="flex min-h-11 items-center gap-2">
          <input type="checkbox" checked={pair.includes(r)}
            disabled={pair.length === 2 && !pair.includes(r)}
            onChange={e => setPicked(e.target.checked ? [...pair, r] : pair.filter(p => p !== r))} />
          <bdi className="break-all">{r.local_label}</bdi>
        </label>)}
      </fieldset>}
      {pair.length === 2 && <>
        {!setup.loaded && <p role="status">Checking project access…</p>}
        {!senders.length && <>
          <p>Choose a project for these questions. No files are shared.</p>
          <Suspense fallback={<p role="status">Opening setup…</p>}>
            <ProjectSetup app="dashboard" name="Guard" settings={setup.settings} refreshing={!setup.loaded}
              ready={p => { setProject(p.scope_id); setup.refresh(); }} />
          </Suspense>
        </>}
        <ProjectChoice label="Project for direct questions" senders={senders} selected={selected} onChange={setProject} />
        {selected && <PeerPermission key={key} pairKey={key} network={network} epoch={epoch} project={selected} routes={pair} />}
      </>}
    </div>}
  </details>;
}

// A linked inbox already identifies an agent. No local cloud profile, folder
// or guessed provider mapping is needed. Keep old selections visible on loss.
export function useTeamInboxes(
  all: ContextWorkspaceScope[], inboxes: AgentNetworkContextRecipient[],
  epoch: number | null | undefined, network: string, device: string,
  thread: Thread | null | undefined, localAgents: Recipient[], fresh: boolean,
  codex: ContextWorkspaceScope[], choose: (team: Recipient[]) => boolean,
  setup?: Setup,
) {
  const [picked, setPicked] = useState<{ scope: string; routes: Address[] }>();
  const [sender, setSender] = useState<string>();
  const [setupRevision, resetSetup] = useState(0);
  const scope = JSON.stringify([network, device, epoch]);
  const routes = picked?.routes ?? [];
  const active = routes.length > 0;
  const eligible = inboxes.filter(r => r.owner_questions);
  const options = eligible.flatMap(({ key_id, uaid, local_label }) =>
    local_label?.trim() &&
    eligible.filter(other => other.local_label === local_label).length === 1
      ? [{ key_id, uaid, local_label }] : []);
  const current = (r: Address) => options.some(o => o.key_id === r.key_id && o.uaid === r.uaid && o.local_label === r.local_label);
  const stale = active && (picked?.scope !== scope || !routes.every(current));
  const senders = all.filter(p => p.app === "dashboard" && !p.revoked);
  let sending = senders.find(p => p.scope_id === sender);
  if (sender === undefined && senders.length === 1) sending = senders[0];
  const plan = active && !stale && fresh && sending && epoch != null
    ? { epoch, sender_scope: sending.scope_id, routes } : undefined;
  const selected = stale ? [] : routes;
  const ambiguous = ambiguousLabels(eligible.map(r => r.local_label ?? ""));
  const peers = options.filter(r => !ambiguous(r.local_label)).sort((a,b) => a.key_id.localeCompare(b.key_id));
  const direct = setup && peers.length > 0 && <div key={scope} className="space-y-2">
    {peers.length >= 2 && <DirectQuestions options={peers} {...{ network, epoch, setup, scope, senders }} />}
    <AppInboxPermission {...{ network, device, epoch, peers }} reread={setup.reread}
      senders={setup.loaded ? senders : []} projectChoice={ProjectChoice}
      setup={!setup.loaded ? <p>Checking project access…</p> : <Suspense fallback={<p>Opening setup…</p>}>
        <ProjectSetup app="dashboard" name="Guard" settings={setup.settings} refreshing={false} ready={setup.refresh} />
      </Suspense>} />
  </div>;
  const names = [...selected.map(r => destination("inbox:" + r.local_label)), ...localAgents.map(p => destination(p.app))];
  const last = thread?.previous_inboxes;
  const again = last && last.epoch === epoch && last.routes.every(current) && thread?.follow_up_scopes?.[0] === sending?.scope_id
    ? last.routes : undefined;
  const ordered = again?.length === options.length ? again : options;
  const oneLocal = codex.length === 1 ? codex[0] : undefined;
  function select(next: Address[]) {
    setPicked(next.length ? { scope, routes: next } : undefined);
  }
  const panel = (options.length > 0 || active) && (
    <div className="space-y-2 text-sm">
      {!active && !localAgents.length && options.length === 2 && (
        <ActionButton variant="outline" onClick={() => {
          if (choose(oneLocal ? [oneLocal] : [])) select(ordered);
        }}>Ask {new Intl.ListFormat("en").format([...ordered.map(r => r.local_label), ...(oneLocal ? [name(oneLocal.app)] : [])])}</ActionButton>
      )}
      {stale ? <div role="alert">A connection changed. Check the agents again before sending.
        <ActionButton variant="quiet" onClick={() => select([])}>Clear cloud selection</ActionButton>
      </div> : <div className="flex flex-wrap gap-2">
        {options.map(r => {
          const i = routes.findIndex(other => other.key_id === r.key_id);
          return <label key={r.key_id} className={`flex min-h-11 min-w-0 max-w-full cursor-pointer items-center gap-2 rounded-xl border px-3 ${i >= 0 ? "border-blue-400 bg-blue-50 text-blue-900" : "border-slate-200"}`}>
            <input type="checkbox" checked={i >= 0} disabled={i < 0 && routes.length >= 2}
              onChange={() => select(i >= 0 ? routes.filter(x => x !== routes[i]) : [...routes, r])} />
            <span className="min-w-0 [overflow-wrap:anywhere]">{i >= 0 && (i + 1) + ". "}<bdi>{destination("inbox:" + r.local_label)}</bdi></span>
          </label>;
        })}
      </div>}
      {active && !stale && <>
        {routes.length === 2 && <button type="button" className="min-h-11 underline" onClick={() => select([...routes].reverse())}>
          Ask {routes[1].local_label} first
        </button>}
        {!senders.length && !setup && <p>Choose a sending project in Context to use linked agents.</p>}
        <ProjectChoice label="Send from" senders={senders} selected={sending} onChange={setSender} />
        {setup && <Suspense fallback={<p role="status">Opening setup…</p>}>
          {!senders.length && <p>Choose where Guard keeps your sent notes. No files are shared.</p>}
          <ProjectSetup key={JSON.stringify([scope, setupRevision])}
            app="dashboard" name="Guard" settings={setup.settings} refreshing={!setup.loaded}
            additional={senders.length > 0} onExpand={() => setSender("")}
            ready={project => { setSender(project.scope_id); resetSetup(n => n + 1); setup.refresh(); }} />
        </Suspense>}
        {!fresh && <p role="status">Use a fresh local session or deselect the open chat to continue.</p>}
        <p>For a request sent from Guard, keep Guard running for up to an hour. Each agent sees earlier replies when it checks in.</p>
      </>}
    </div>
  );
  return { active, plan, panel, direct, names, count: selected.length, ambiguous: options.length < inboxes.filter(r => r.owner_questions).length, clear: () => select([]) };
}
