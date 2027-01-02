import { lazy, Suspense, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import type { ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import type { AgentNetworkContextRecipient } from "./guard-api";
import { destination, name, type Thread } from "./network-thread-transcript";
import type { Recipient } from "./network-thread-recipients";
import { PeerPermission } from "./network-peer-permission";

type Address = { key_id: string; uaid: string; local_label: string };
const ProjectSetup = lazy(() => import("./network-project-setup"));

// A linked inbox already identifies an agent. No local cloud profile, folder
// or guessed provider mapping is needed. Keep old selections visible on loss.
export function useTeamInboxes(
  all: ContextWorkspaceScope[], inboxes: AgentNetworkContextRecipient[],
  epoch: number | null | undefined, network: string, device: string,
  thread: Thread | null | undefined, localAgents: Recipient[], fresh: boolean,
  codex: ContextWorkspaceScope[], choose: (team: Recipient[]) => boolean,
  setup?: { settings: () => void; refresh: () => void; loaded: boolean },
) {
  const [picked, setPicked] = useState<{ scope: string; routes: Address[] }>();
  const [sender, setSender] = useState<string>();
  const [setupRevision, resetSetup] = useState(0);
  const scope = JSON.stringify([network, device, epoch]);
  const routes = picked?.routes ?? [];
  const active = routes.length > 0;
  const options = inboxes.flatMap(({ key_id, uaid, local_label, owner_questions }) =>
    owner_questions && local_label?.trim() &&
    inboxes.filter(other => other.local_label === local_label).length === 1
      ? [{ key_id, uaid, local_label }] : []);
  const current = (r: Address) => options.some(o => o.key_id === r.key_id && o.uaid === r.uaid && o.local_label === r.local_label);
  const stale = active && (picked?.scope !== scope || !routes.every(current));
  const senders = all.filter(p => p.app === "dashboard" && !p.revoked);
  let sending = senders.find(p => p.scope_id === sender);
  if (sender === undefined && senders.length === 1) sending = senders[0];
  const plan = active && !stale && fresh && sending && epoch != null
    ? { epoch, sender_scope: sending.scope_id, routes } : undefined;
  const selected = stale ? [] : routes;
  const pair = [...selected].sort((a,b) => a.key_id.localeCompare(b.key_id));
  const pairKey = JSON.stringify([scope, pair, sending?.scope_id]);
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
        {senders.length === 1 && sending && <p>Send from <bdi className="break-all">{sending.workspace}</bdi></p>}
        {senders.length > 0 && (!sending || senders.length > 1) && <label className="block">Send from
            <select className="mt-1 block w-full rounded-lg border bg-white p-2" value={sending?.scope_id ?? ""} onChange={e => setSender(e.target.value)}>
              <option value="">Choose a project</option>
              {senders.map(p => <option key={p.scope_id} value={p.scope_id}>{p.workspace}</option>)}
            </select>
          </label>}
        {setup && <Suspense fallback={<p role="status">Opening setup…</p>}>
          {!senders.length && <p>Choose where Guard keeps your sent notes. No files are shared.</p>}
          <ProjectSetup key={JSON.stringify([scope, setupRevision])}
            app="dashboard" name="Guard" settings={setup.settings} refreshing={!setup.loaded}
            additional={senders.length > 0} onExpand={() => setSender("")}
            ready={project => { setSender(project.scope_id); resetSetup(n => n + 1); setup.refresh(); }} />
        </Suspense>}
        {!fresh && <p role="status">Use a fresh local session or deselect the open chat to continue.</p>}
        {pair.length === 2 && <PeerPermission key={pairKey} pairKey={pairKey}
          network={network} epoch={epoch} project={setup?.loaded ? sending : undefined} routes={pair} />}
        <p>For a request sent from Guard, keep Guard running for up to an hour. Each agent sees earlier replies when it checks in.</p>
      </>}
    </div>
  );
  return { active, plan, panel, names, count: selected.length, ambiguous: options.length < inboxes.filter(r => r.owner_questions).length, clear: () => select([]) };
}
