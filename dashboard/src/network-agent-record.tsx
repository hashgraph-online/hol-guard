import { useState } from "react";
import { ActionButton, Badge } from "./approval-center-primitives";
import type { AgentNetworkAgent } from "./guard-api";
import { harnessDisplayName } from "./approval-center-utils";
import { providerLabel } from "./network-choice-labels";
import { localName } from "./network-app-checks";

export function NetworkAgentRecord({ agent, change, cluster, inCluster }: {
  inCluster?: boolean;
  cluster?: string;
  agent: AgentNetworkAgent;
  change: (id: string, action: "approve" | "pause" | "revoke", body?: Record<string, string>) => Promise<void>;
}) {
  const [fingerprint, setFingerprint] = useState("");
  const [busy, setBusy] = useState(false);
  const [removing, setRemoving] = useState(false);
  const paused = agent.state === "paused";
  const review = paused || agent.state === "pending_pairing";
  let label: string = agent.state;
  if (agent.state === "paired") label = "Key paired";
  if (agent.state === "pending_pairing") label = "Check key";
  if (agent.state === "paused") label = "Paused";
  if (agent.state === "revoked") label = "Revoked";
  const key = fingerprint.trim().toLowerCase();
  const valid = /^[a-f0-9]{64}$/.test(key) && key.startsWith(agent.fingerprint_prefix);
  async function update(action: "approve" | "pause" | "revoke") {
    if (busy || (action === "approve" && (!review || !valid))) return;
    setBusy(true);
    setFingerprint("");
    try {
      await change(agent.agent_id, action, action === "approve" ? {
        network_id: agent.network_id, expected_state: agent.state, expected_last_seen_at: agent.last_seen_at,
        fingerprint_sha256: key,
      } : undefined);
    } finally {
      setBusy(false);
    }
  }
  if (agent.state === "local") {
    const name = localName(agent.provider, harnessDisplayName(agent.provider));
    const destination = cluster ?? agent.network_id;
    return <div className="flex min-h-16 flex-wrap items-center justify-between gap-x-4 gap-y-2 py-2 text-sm">
      <div className="min-w-0 [overflow-wrap:anywhere]">
        <p className="font-semibold text-brand-dark">{name}</p>
        <p className="text-slate-600">This device{!inCluster && <> · <bdi>{destination}</bdi></>}</p>
      </div>
      {removing ? <fieldset disabled={busy} className="w-full min-w-0 space-y-2 rounded-lg bg-surface-1 p-4 leading-6">
        <legend className="break-all font-semibold">Remove {name} from <bdi>{destination}</bdi>?</legend>
        <p>Unread notes shared with or by {name} here will expire. Notes already read can’t be recalled.</p>
        <p>Connected chats keep their project access. You can end it separately in CIGAR.</p>
        <div className="flex flex-wrap gap-2">
          <ActionButton autoFocus variant="outline" onClick={() => setRemoving(false)}>Cancel</ActionButton>
          <ActionButton variant="quiet" disabled={busy} href="/cigar?section=access">Review project access</ActionButton>
          <ActionButton onClick={() => void update("revoke")}>{busy ? "Removing…" : "Remove " + name}</ActionButton>
        </div>
      </fieldset> : <ActionButton aria-label={`Remove from Cluster · ${name} · ${destination}`}
        variant="quiet" onClick={() => setRemoving(true)}>Remove from Cluster</ActionButton>}
    </div>;
  }
  return <fieldset disabled={busy} className="min-w-0 space-y-2 py-3 text-sm leading-6">
    <legend className="sr-only"><bdi>{agent.display_name}</bdi> · <bdi>{providerLabel(agent.provider)}</bdi></legend>
    <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1">
      <div className="min-w-0 [overflow-wrap:anywhere]">
        <p aria-hidden="true" className="font-semibold text-brand-dark"><bdi>{agent.display_name}</bdi> · <bdi>{providerLabel(agent.provider)}</bdi></p>
        {cluster && !inCluster && <p className="text-slate-600"><bdi>{cluster}</bdi></p>}
      </div>
      <div className="flex flex-wrap items-center gap-2"><Badge tone={agent.state === "pending_pairing" ? "attention" : "default"}>
        {label}
      </Badge>
        {agent.state === "paired" && <ActionButton variant="quiet" onClick={() => void update("pause")}>Pause</ActionButton>}
        {!review && agent.state !== "revoked" && <ActionButton variant="quiet" onClick={() => void update("revoke")}>Revoke</ActionButton>}
      </div>
    </div>
    <details className="text-slate-600">
      <summary className="cursor-pointer">Key and agent details</summary>
      <p className="mt-1 break-all">{agent.network_id} · {agent.agent_id} · Key {agent.fingerprint_prefix}…</p>
    </details>
    {review && <>
      <p className="max-w-2xl">Get the fingerprint from the agent through a trusted channel. Pairing lets Guard accept messages signed by this key. It doesn’t verify who owns the agent or grant access to your tools.</p>
      <label className="grid max-w-2xl gap-1 font-medium">Full fingerprint from the agent
        <input autoComplete="off" spellCheck={false} value={fingerprint} placeholder="64 hexadecimal characters"
          onChange={event => setFingerprint(event.target.value)} className="min-h-11 min-w-0 rounded-lg border border-brand-dark/25 bg-white px-3 font-mono" />
      </label>
      {key && !valid && <p role="status">{/^[a-f0-9]{64}$/.test(key)
        ? "The key prefix doesn’t match. Check which agent you selected." : "Enter all 64 hexadecimal characters."}</p>}
    </>}
    {review && <div className="flex flex-wrap gap-2">
      <ActionButton disabled={!valid || busy} onClick={() => void update("approve")}>{paused ? "Resume pairing" : "Pair key"}</ActionButton>
      <ActionButton variant="quiet" onClick={() => void update("revoke")}>Revoke</ActionButton>
    </div>}
  </fieldset>;
}
