import { useEffect, useState } from "react";
import { ActionButton, Tag, type TagTone } from "./approval-center-primitives";
import { fetchAgentNetworkWork, updateAgentNetworkWork, type AgentNetworkWorkItem } from "./guard-api";

type Control = "pause" | "stop" | "cancel" | "expire";
const controls: Record<AgentNetworkWorkItem["state"], Control[]> = {
  awaiting_approval: ["cancel"],
  approved: ["cancel"],
  running: ["pause", "stop"],
  paused: ["stop", "cancel"],
  completed: [], canceled: [], stopped: [], expired: [],
};
const labels = { pause: "Pause", stop: "Stop", cancel: "Cancel", expire: "Mark expired" };

export function NetworkWorkRow({ work, busy, onAction, now = Date.now() }: {
  now?: number;
  work: AgentNetworkWorkItem;
  busy: boolean;
  onAction: (action: Control) => void;
}) {
  const deadline = Date.parse(work.deadline_at);
  const available = controls[work.state] ?? [];
  const overdue = available.length > 0 && deadline <= now;
  const actions: Control[] = overdue ? [...available, "expire"] : available;
  let tone: TagTone = "info";
  if (work.state === "completed") tone = "green";
  else if (overdue || work.state === "awaiting_approval") tone = "amber";
  return (
    <li className="flex flex-col gap-3 py-4 sm:flex-row sm:items-start sm:justify-between">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <strong className="break-all text-brand-dark">{work.work_id}</strong>
          <Tag tone={tone}>
            {work.state === "awaiting_approval" ? "Awaiting approval" : work.state.charAt(0).toUpperCase() + work.state.slice(1)}
          </Tag>
        </div>
        <p className="mt-1 text-sm text-slate-600">
          {work.mode === "run" ? "Run" : "Plan"} · {work.budget_units.toLocaleString()} budget {work.budget_units === 1 ? "unit" : "units"}
        </p>
        <p className="text-sm text-slate-600">
          {overdue ? "Deadline passed" : "Deadline"} · <time dateTime={work.deadline_at}>{Number.isFinite(deadline)
            ? new Date(deadline).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "Unavailable"}</time>
        </p>
        {work.result_digest && <details className="mt-2 text-sm text-slate-700">
          <summary className="cursor-pointer">Result digest</summary>
          <code className="select-all break-all">{work.result_digest}</code>
        </details>}
      </div>
      {actions.length > 0 && <div className="flex flex-wrap gap-2 sm:max-w-[55%] sm:justify-end">
        {actions.map(action => <ActionButton key={action} disabled={busy} variant="outline"
          aria-label={labels[action] + " " + work.work_id} onClick={() => onAction(action)}>
          {labels[action]}
        </ActionButton>)}
      </div>}
    </li>
  );
}

export function NetworkWorkPanel({ active }: { active: boolean }) {
  const [items, setItems] = useState<AgentNetworkWorkItem[] | null>(null);
  const [pending, setPending] = useState(true);
  const [changing, setChanging] = useState(false);
  const [loadFailed, setLoadFailed] = useState(false);
  const [changeFailed, setChangeFailed] = useState(false);
  const [revision, setRevision] = useState(0);
  const [, tick] = useState(0);
  const now = Date.now();
  const nextDeadline = active ? items?.reduce((next, work) => {
    const deadline = Date.parse(work.deadline_at);
    return controls[work.state]?.length && deadline > now ? Math.min(next, deadline) : next;
  }, Infinity) : undefined;
  useEffect(() => {
    if (nextDeadline === undefined || !Number.isFinite(nextDeadline)) return;
    const delay = Math.max(0, Math.min(nextDeadline - Date.now(), 2_147_483_647));
    const timer = window.setTimeout(() => tick(value => value + 1), delay);
    return () => window.clearTimeout(timer);
  }, [nextDeadline, now]);
  useEffect(() => {
    if (!active || changing) return;
    setPending(true);
    let current = true;
    void fetchAgentNetworkWork().then(response => {
      if (current) {
        setItems(response.items);
        setLoadFailed(false);
      }
    }).catch(() => {
      if (current) {
        setItems(null);
        setLoadFailed(true);
      }
    }).finally(() => { if (current) setPending(false); });
    return () => { current = false; };
  }, [active, changing, revision]);

  async function change(id: string, action: Control) {
    setPending(true);
    setChanging(true);
    setChangeFailed(false);
    try {
      await updateAgentNetworkWork(id, action);
    } catch {
      setChangeFailed(true);
    }
    setChanging(false);
    setRevision(value => value + 1);
  }

  if (!active) return null;
  return <div className="mt-4" aria-busy={pending}>
    <ActionButton disabled={pending} variant="quiet" onClick={() => {
      setChangeFailed(false);
      setPending(true);
      setRevision(value => value + 1);
    }}>{pending ? "Checking work…" : "Refresh work"}</ActionButton>
    {loadFailed && <p role="alert" className="mt-2 text-sm text-red-800">Guard could not load work. Refresh to check the latest state.</p>}
    {changeFailed && <p role="alert" className="mt-2 text-sm text-red-800">Guard could not confirm the change. Check the latest state before trying again.</p>}
    <div role="status" className="text-sm text-slate-600">
      {items?.length === 0 && "No delegated work has been requested."}
    </div>
    <ul className="divide-y divide-slate-200">
      {items?.map(work => <NetworkWorkRow key={work.work_id} work={work} busy={pending} now={now}
        onAction={action => void change(work.work_id, action)} />)}
    </ul>
  </div>;
}
