import { useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import type { AgentNetworkAuditRecord } from "./guard-api";

const decisionLabels = new Map([
  ["context_send:approved", "Approved for sending"],
  ["context_send:relayed", "Encrypted message relayed"],
  ["context_send:acknowledged", "Relay reported delivery"],
  ["context_send:peer_verified", "Recipient confirmed delivery"],
  ["context_send:expired", "Message expired"],
  ["context_send:stale", "Not sent · Review the message again"],
  ["context_send:cancelled", "Cancelled before sending"],
  ["context_review:admitted", "Accepted into a project"],
  ["context_review:rejected", "Declined"],
  ["context_review:reported", "Reported"],
  ["local_app_added:local", "Added an app on this device"],
  ["network_joined:joined", "Joined a Cluster"],
  ["member_reviewed:revoked", "Removed an agent"],
  ["member_reviewed:paired", "Paired an agent"],
  ["member_reviewed:paused", "Paused an agent"],
  ["runtime_registered:pending_pairing", "Registered an agent for pairing"],
  ["recovery_acknowledged:ready", "Acknowledged recovery"],
]);

export function ClusterHistory({ items }: { items: AgentNetworkAuditRecord[] }) {
  const [limit, setLimit] = useState(25);
  if (!items.length) return <div className="text-sm leading-6"><p className="font-semibold text-brand-dark">Nothing here yet</p><p className="max-w-xl text-slate-600">When you approve, decline or remove something in a Cluster, Guard records it here.</p></div>;
  // Older histories could reuse an ID once retention filled up.
  const occurrences = new Map<string, number>();
  const rows = items.slice(-limit).reverse().map(event => {
    const id = event.event_id + ":" + event.at;
    const count = occurrences.get(id) ?? 0;
    occurrences.set(id, count + 1);
    return { event, key: id + ":" + count };
  });
  return <>
    <ol className="divide-y divide-brand-dark/10 border-y border-brand-dark/10 text-sm">
      {rows.map(({ event, key }) =>
        <li key={key} className="py-3">
          <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
            <strong className="font-medium text-brand-dark">{decisionLabels.get(event.action + ":" + event.outcome) ?? "Cluster update"}</strong>
            <time className="text-slate-600" dateTime={event.at}>{new Date(event.at).toLocaleString()}</time>
          </div>
          <details className="mt-1 text-slate-600">
            <summary className="cursor-pointer py-1">Reference {event.target_digest.slice(0, 12)}…</summary>
            <code className="block break-all">{event.target_digest}</code>
            <p className="break-all">{event.action} · {event.outcome}</p>
          </details>
        </li>)}
    </ol>
    {items.length > limit && <ActionButton variant="quiet" onClick={() => setLimit(limit + 25)}>Show older decisions</ActionButton>}
  </>;
}
