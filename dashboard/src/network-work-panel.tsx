import { lazy, Suspense, useEffect, useState } from "react";
import { ActionButton, Tag, type TagTone } from "./approval-center-primitives";
import { fetchAgentNetworkWork, updateAgentNetworkWork, type AgentNetworkWorkItem } from "./guard-api";

type Control = "pause" | "stop" | "cancel" | "expire";
const NetworkRun = lazy(() => import("./network-run"));
const controls: Record<AgentNetworkWorkItem["state"], Control[]> = {
  awaiting_approval: ["cancel"],
  approved: ["cancel"],
  dispatching: ["cancel"],
  failed: [],
  running: ["pause", "stop"],
  paused: ["stop", "cancel"],
  completed: [], canceled: [], stopped: [], expired: [],
};
const labels = { pause: "Pause", stop: "Stop", cancel: "Cancel", expire: "Mark expired" };
const requested = { pause: "Pause", stop: "Stop", cancel: "Cancellation", expire: "Expiry" };
const confirmedState = { pause: "paused", stop: "stopped", cancel: "canceled", expire: "expired" };
const receiptWindow = 30_000;

function remaining(work: AgentNetworkWorkItem, now: number) {
  const since = work.pending_control?.requested_at ?? (work.state === "dispatching" ? work.updated_at : null);
  if (!since) return 0;
  const elapsed = now - Date.parse(since);
  return Number.isFinite(elapsed) && elapsed >= 0 ? Math.max(0, receiptWindow - elapsed) : 0;
}

export function NetworkWorkRow({ work, busy, onAction, onReview, now = Date.now(), position = 1 }: {
  position?: number;
  onReview?: () => void;
  now?: number;
  work: AgentNetworkWorkItem;
  busy: boolean;
  onAction: (action: Control) => void;
}) {
  const deadline = Date.parse(work.deadline_at);
  const available = controls[work.state] ?? [];
  const overdue = available.length > 0 && deadline <= now;
  const pending = work.pending_control;
  const waiting = remaining(work, now) > 0;
  const reference = work.work_id.length <= 20 ? work.work_id
    : "work item " + position + " ending in " + work.work_id.slice(-6);
  let actions: Control[] = overdue ? [...available, "expire"] : available;
  if (pending) actions = pending.action === "pause" ? actions.filter(action => action !== "pause") : [];
  let tone: TagTone = "info";
  let stateLabel = work.state === "awaiting_approval" ? "Awaiting approval" : work.state.charAt(0).toUpperCase() + work.state.slice(1);
  if (pending) stateLabel = waiting ? requested[pending.action] + " requested" : "Status unknown";
  else if (work.state === "dispatching") stateLabel = waiting ? "Starting" : "Start unconfirmed";
  if (work.state === "completed") tone = "green";
  else if (pending || overdue || ["awaiting_approval", "dispatching", "failed"].includes(work.state)) tone = "amber";
  return (
    <li className="flex flex-col gap-3 py-4 sm:flex-row sm:items-start sm:justify-between">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <strong className="break-all text-brand-dark">{work.origin ? "From " + work.origin.sender_key_id : work.work_id}</strong>
          <div role="status" aria-atomic="true" className="text-sm text-slate-700">
            {/* Some readers announce only the changed text node, even in an atomic region. */}
            <span className="sr-only">{reference + ". " + stateLabel}</span>
            <span aria-hidden="true"><Tag tone={tone}>{stateLabel}</Tag></span>
            {!pending && work.state === "dispatching" && <p className="mt-1">
              {waiting ? "Waiting for the local agent to confirm." : "Refresh work to check the original request. Guard won’t start a second run."}
            </p>}
            {pending && <p className="mt-1">
              {waiting ? "Waiting for the executor to confirm." : requested[pending.action] + " hasn’t been confirmed. Refresh work to check again."}
            </p>}
          </div>
        </div>
        {work.origin && <details className="mt-1 break-all text-sm text-slate-600">
          <summary>Request details</summary>
          <p>Cluster {work.origin.network_id} · Epoch {work.origin.epoch}</p>
          <p>Request {work.origin.package_id}</p>
          <p>Local receipt {work.work_id}</p>
        </details>}
        <p className="mt-1 text-sm text-slate-600">
          {work.mode === "run" ? "Run" : "Plan"} · Up to {work.budget_units.toLocaleString()} s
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
        {onReview && (work.mode === "run" || work.mode === "plan") && work.origin?.scope_id && work.state === "awaiting_approval"
          && !pending && deadline > now && <ActionButton disabled={busy} onClick={onReview}>
            {work.mode === "plan" ? "Set up plan" : "Set up run"}<span className="sr-only"> for {reference}</span>
          </ActionButton>}
        {actions.map(action => <ActionButton key={action} disabled={busy} variant="outline"
          aria-label={labels[action] + " " + reference} onClick={() => onAction(action)}>
          {labels[action]}
        </ActionButton>)}
      </div>}
    </li>
  );
}

export function NetworkWorkPanel({ active, networkId, onNavigate }: { active: boolean; networkId?: string | null; onNavigate?: (path: string) => void }) {
  const [selected, setSelected] = useState<string | null>(null);
  const [unknown, setUnknown] = useState(false);
  useEffect(() => { if (!active) setSelected(null); }, [active]);
  const [items, setItems] = useState<AgentNetworkWorkItem[] | null>(null);
  const [pending, setPending] = useState(true);
  const [changing, setChanging] = useState(false);
  const [loadFailed, setLoadFailed] = useState(false);
  const [unconfirmedChange, setUnconfirmedChange] = useState<{ id: string; action: Control } | null>(null);
  const [revision, setRevision] = useState(0);
  const [, tick] = useState(0);
  const now = Date.now();
  const receiptDue = items?.reduce((next, work) => {
    if (work.origin && work.state === "running" && !work.pending_control) return Math.min(next, now + 3000);
    const left = remaining(work, now);
    return left > 0 ? Math.min(next, now + left) : next;
  }, Infinity);
  useEffect(() => {
    if (!active || pending || !receiptDue || !Number.isFinite(receiptDue)) return;
    const timer = window.setTimeout(() => setRevision(value => value + 1),
      Math.max(0, Math.min(3000, receiptDue - Date.now())));
    return () => window.clearTimeout(timer);
  }, [active, pending, receiptDue]);
  const nextDeadline = active ? items?.reduce((next, work) => {
    const deadline = Date.parse(work.deadline_at);
    return controls[work.state]?.length && deadline > now ? Math.min(next, deadline) : next;
  }, receiptDue ?? Infinity) : undefined;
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
        if (!Array.isArray(response?.items)) throw new Error("Work unavailable");
        setItems(networkId ? response.items.filter(item => item.origin?.network_id === networkId) : response.items);
        setUnconfirmedChange(change => {
          if (!change) return null;
          const item = response.items.find(work => work.work_id === change.id);
          return item?.state === confirmedState[change.action] || item?.pending_control?.action === change.action
            ? null : change;
        });
        setLoadFailed(false);
      }
    }).catch(() => {
      if (current) {
        // Keep the mounted draft and pending receipts. Stale rows are read-only.
        setLoadFailed(true);
      }
    }).finally(() => { if (current) setPending(false); });
    return () => { current = false; };
  }, [active, changing, revision, networkId]);

  async function change(id: string, action: Control) {
    // Keep a local request time until the first authoritative read, even
    // when the command response or that first read is lost.
    const requested_at = new Date().toISOString();
    setItems(previous => previous?.map(work =>
      work.work_id === id && (work.state === "running" || work.state === "paused" || work.state === "dispatching")
        ? { ...work, pending_control: { action, requested_at } } : work
    ) ?? null);
    setPending(true);
    setChanging(true);
    setUnconfirmedChange(null);
    try {
      await updateAgentNetworkWork(id, action);
    } catch {
      setUnconfirmedChange({ id, action });
    }
    setChanging(false);
    setRevision(value => value + 1);
  }

  const review = items?.find(item => item.work_id === selected && item.state === "awaiting_approval"
    && (item.mode === "run" || item.mode === "plan") && item.origin && !item.pending_control && Date.parse(item.deadline_at) > now);
  if (!active) return null;
  return <div className="mt-4" aria-busy={pending}>
    <ActionButton disabled={pending} variant="quiet" onClick={() => {
      setUnknown(false);
      setPending(true);
      setRevision(value => value + 1);
    }}>{pending ? "Checking work…" : "Refresh work"}</ActionButton>
    {loadFailed && <p role="alert" className="mt-2 text-sm text-red-800">Guard could not load work. Refresh to check the latest state.</p>}
    {unconfirmedChange && <p role="alert" className="mt-2 text-sm text-red-800">Guard could not confirm the change. Check the latest state before trying again.</p>}
    <div role="status" className="text-sm text-slate-600">
      {items?.length === 0 && "No delegated work has been requested."}
    </div>
    {unknown && <p role="alert">Guard could not confirm the launch. Refresh work to check its receipt before trying again.</p>}
    {review && onNavigate && <Suspense fallback={<p role="status">Loading local agent setup…</p>}>
      <NetworkRun key={review.work_id} work={review} onNavigate={onNavigate} onClose={() => setSelected(null)}
        onSubmitted={uncertain => {
          setSelected(null);
          setUnknown(uncertain);
          setPending(true);
          setRevision(value => value + 1);
        }} />
    </Suspense>}
    <ul className="divide-y divide-slate-200">
      {items?.map((work, index) => <NetworkWorkRow key={work.work_id} work={work} position={index + 1} busy={pending || loadFailed} now={now}
        onReview={onNavigate && !unknown ? () => setSelected(work.work_id) : undefined}
        onAction={action => void change(work.work_id, action)} />)}
    </ul>
  </div>;
}
