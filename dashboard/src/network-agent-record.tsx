import { useState } from "react";
import { ActionButton, Badge } from "./approval-center-primitives";
import type { AgentNetworkAgent } from "./guard-api";
import { harnessDisplayName } from "./approval-center-utils";
import { localName } from "./network-app-checks";

export function NetworkAgentRecord({ agent, change, cluster }: {
  cluster?: string;
  agent: AgentNetworkAgent;
  change: (id: string, action: "approve" | "pause" | "revoke", body?: Record<string, string>) => Promise<void>;
}) {
  const [fingerprint, setFingerprint] = useState("");
  const [busy, setBusy] = useState(false);
  const paused = agent.state === "paused";
  const review = paused || agent.state === "pending_pairing";
  let label: string = agent.state;
  if (agent.state === "paired") label = "Key paired";
  if (agent.state === "pending_pairing") label = "Check key";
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
  if (agent.state === "local") return <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
    <span className="break-all">{localName(agent.provider, harnessDisplayName(agent.provider))} · This device · <bdi>{cluster ?? agent.network_id}</bdi></span>
    <ActionButton aria-label={`Remove from Cluster · ${localName(agent.provider, harnessDisplayName(agent.provider))} · ${cluster ?? agent.network_id}`} variant="quiet" disabled={busy} onClick={() => void update("revoke")}>Remove from Cluster</ActionButton>
  </div>;
  return <fieldset disabled={busy} className="min-w-0 space-y-3 rounded-xl border border-slate-200 p-4 text-sm">
    <legend className="px-1 font-semibold break-all"><bdi>{agent.display_name}</bdi> · <bdi>{agent.provider}</bdi></legend>
    <p className="break-all">{agent.network_id} · {agent.agent_id} · Key {agent.fingerprint_prefix}…</p>
    <Badge tone={agent.state === "paired" ? "success" : "info"}>
      {label}
    </Badge>
    {review && <>
      <p>Get the fingerprint from the agent through a trusted channel. Pairing lets Guard accept messages signed by this key. It doesn’t verify who owns the agent or grant access to your tools.</p>
      <label className="grid gap-1 font-medium">Full fingerprint from the agent
        <input autoComplete="off" spellCheck={false} value={fingerprint} placeholder="64 hexadecimal characters"
          onChange={event => setFingerprint(event.target.value)} className="min-h-11 min-w-0 rounded-lg border px-3 font-mono" />
      </label>
      {key && !valid && <p role="status">{/^[a-f0-9]{64}$/.test(key)
        ? "The key prefix doesn’t match. Check which agent you selected." : "Enter all 64 hexadecimal characters."}</p>}
    </>}
    <div className="flex flex-wrap gap-2">
      {review && <ActionButton disabled={!valid || busy} onClick={() => void update("approve")}>{paused ? "Resume pairing" : "Pair key"}</ActionButton>}
      {agent.state === "paired" && <ActionButton variant="quiet" onClick={() => void update("pause")}>Pause</ActionButton>}
      {agent.state !== "revoked" && <ActionButton variant="quiet" onClick={() => void update("revoke")}>Revoke</ActionButton>}
    </div>
  </fieldset>;
}
