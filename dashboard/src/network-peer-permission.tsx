import { useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { ContextAssistanceApiError } from "./context-assistance/api";
import { AgentNetworkContextApprovalStaleError, fetchSettings, submitAgentNetworkHookEffect, type AgentNetworkContextApproval } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { matchesNetwork } from "./network-note-draft";
import { InboxChecks } from "./network-profile-devices";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";
import { useExpired } from "./network-transfer";

type Permission = {
  approvals: { binding: AgentNetworkContextApproval; status: { message_id: string } }[];
  expires_at: string;
};

// Keep a single attempt across view switches. Never retain the approval proof.
type Attempt = { id: string; coordinate: boolean; permission?: Permission; until: number; busy?: boolean; started?: boolean };
const attempts = new Map<string, Attempt>();
function currentAttempt(key: string) {
  for (const [k, v] of attempts) if (v.until <= Date.now() && !v.busy) attempts.delete(k);
  return attempts.get(key);
}

export function PeerPermission({ network, epoch, project, routes, pairKey }: {
  pairKey: string;
  network: string; epoch?: number | null; project?: ContextWorkspaceScope;
  routes: { key_id: string; uaid: string; local_label: string }[];
}) {
  const scope = project?.scope_id;
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig>();
  const [pending, setPending] = useState<Permission | undefined>(() => currentAttempt(pairKey)?.permission);
  const [coordinate, setCoordinate] = useState(() => currentAttempt(pairKey)?.coordinate ?? false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const active = useRef(true);
  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);
  const expired = useExpired(Date.parse(pending?.expires_at ?? "")) && !!pending;
  const names = new Intl.ListFormat("en").format(routes.map(r => r.local_label));
  const detail = coordinate
    ? names + " can check progress, ask for help and request a review for one hour. They can respond with a choice on tasks you’ve shared with both. No chat text or files are sent."
    : names + " can ask how work is going for one hour. Guard only passes a progress check and a short status, like “Working” or “Done”.";

  async function connect(proof?: ContextProof) {
    if (busy || !scope || epoch == null) return;
    let attempt = currentAttempt(pairKey);
    if (attempt?.busy) { setError("Still checking. Try again in a moment."); return; }
    if (attempt && attempt.coordinate !== coordinate) { setCoordinate(attempt.coordinate); return; }
    if (!attempt) {
      attempt = { coordinate, id: crypto.randomUUID(), until: Date.now() + 3600000 };
      attempts.set(pairKey, attempt);
    }
    attempt.busy = true;
    setBusy(true);
    setError("");
    setStatus("");
    const previousSend = attempt.started;
    let permission = attempt.permission;
    try {
      if (!permission) {
        if (!proof) {
          const config = (await fetchSettings()).settings.approval_gate;
          if (config?.enabled) { setGate(config); return; }
        }
        if (!active.current) return;
        attempt.started = true;
        const result = await requestContextWorkspace("workspace-grant", {
          action: "connect_cluster_peers", request_id: attempt.id, task_coordination: attempt.coordinate, scope_id: scope, network_id: network, epoch, routes,
        }, proof);
        const approvals = result.approvals;
        if (!Array.isArray(approvals) || approvals.length !== 2 ||
            typeof result.expires_at !== "string" || !(Date.parse(result.expires_at) > Date.now()) ||
            !approvals.every((a, i) => matchesNetwork(a?.binding, network) &&
              a.binding.recipient_key_id === routes[i].key_id && typeof a.status?.message_id === "string")) {
          throw new Error();
        }
        permission = { approvals, expires_at: result.expires_at };
        attempt.permission = permission;
        attempt.until = Date.parse(permission.expires_at);
        setGate(undefined);
      }
      if (!active.current) return;
      setPending(permission);
      const results = await Promise.allSettled(permission.approvals.map(async ({ binding, status }) => {
        const result = await submitAgentNetworkHookEffect({ effect: "Submit", binding });
        if (!result || typeof result !== "object" || !("dispatch" in result) ||
            result.review.decision !== "allow" || result.dispatch?.message_id !== status.message_id ||
            result.dispatch.state === "expired") throw new Error();
        return result.dispatch.state;
      }));
      if (results.some(r => r.status === "rejected" && r.reason instanceof AgentNetworkContextApprovalStaleError)) {
        attempts.delete(pairKey);
        setPending(undefined);
        setError("Permission changed. Check both inboxes before sending a new invitation.");
        return;
      }
      if (results.some(r => r.status === "rejected")) throw new Error();
      setStatus(results.every(r => r.status === "fulfilled" && r.value === "peer_verified")
        ? "Both invitations arrived. Confirm the other agent in each private chat."
        : "Permissions sent. Each agent needs to check its inbox.");
    } catch (failure) {
      if (failure instanceof ContextAssistanceApiError) {
        // A refusal precedes grant creation. Preserve an earlier uncertain send.
        if (!permission && failure.code.includes("approval_gate")) attempt.started = previousSend;
        setError(failure.message);
        return;
      }
      setError(permission ? "Guard couldn’t confirm both deliveries. Retry to check the same permissions."
        : "Guard couldn’t confirm permission. Check the project and both agents, then try again.");
    } finally {
      attempt.busy = false;
      // Keep the request id only when the server may have received it.
      if (!attempt.started && attempts.get(pairKey) === attempt) attempts.delete(pairKey);
      setBusy(false);
    }
  }

  let label = "Allow for one hour";
  if (pending && !expired) label = error ? "Retry delivery" : "Check delivery";
  if (busy) label = "Checking…";
  return <details className="rounded-xl border border-slate-200 px-3">
    <summary className="cursor-pointer py-3 font-medium">Let {names} ask each other</summary>
    <div className="space-y-2 pb-3">
      <p>{detail}</p>
      <label className="flex items-start gap-2">
        <input type="checkbox" className="mt-1" checked={coordinate}
          disabled={busy || !!gate || (!!pending && !expired) || !!currentAttempt(pairKey)}
          onChange={e => setCoordinate(e.target.checked)} />
        Also let them ask for help and reviews on shared tasks.
      </label>
      <p>Both agents see each other’s name. Your draft stays here.</p>
      <p>Send the invitations first, then confirm the other agent in each private chat.</p>
      <InboxChecks network={network} direct />
      {expired ? <p>Permission ended.</p> : pending && <p>Ends at {new Date(pending.expires_at).toLocaleTimeString()}.</p>}
      {status && !expired && <p role="status">{status}</p>}
      {error && <p role="alert">{error}</p>}
      {!scope && <p role="status">Choose a sending project above to allow direct questions.</p>}
      {scope && epoch == null && <p role="status">Waiting for Guard to verify both memberships.</p>}
      <ActionButton variant="outline" disabled={busy || !!gate || !scope || epoch == null} onClick={() => void connect()}>
        {label}
      </ActionButton>
    </div>
    {gate && project && <SettingsSaveProofModal open mode="verify-save" gate={gate}
      title="Allow direct questions" detail={detail + " This permission applies to " + project.workspace + " on this device."} confirmLabel="Allow for one hour"
      pending={busy} error={error || null} onCancel={() => { setGate(undefined); setError(""); }} onConfirm={proof => void connect(proof)} />}
  </details>;
}
