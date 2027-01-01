import { useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { requestContextWorkspace, type ContextProof } from "./context-assistance/workspaces-api";
import { fetchSettings, submitAgentNetworkHookEffect, type AgentNetworkContextApproval } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { matchesNetwork } from "./network-note-draft";
import { InboxChecks } from "./network-profile-devices";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";
import { useExpired } from "./network-transfer";

type Permission = {
  approvals: { binding: AgentNetworkContextApproval; status: { message_id: string } }[];
  expires_at: string;
};

export function PeerPermission({ network, epoch, scope, routes }: {
  network: string; epoch?: number | null; scope?: string;
  routes: { key_id: string; uaid: string; local_label: string }[];
}) {
  const [gate, setGate] = useState<GuardApprovalGatePublicConfig>();
  const [pending, setPending] = useState<Permission>();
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
  const detail = names + " can exchange questions and answers directly for one hour. Each sees the other’s name. This doesn’t send your draft or grant file access.";

  async function connect(proof?: ContextProof) {
    if (busy || !scope || epoch == null) return;
    setBusy(true);
    setError("");
    setStatus("");
    let permission = expired ? undefined : pending;
    try {
      if (!permission) {
        if (!proof) {
          const config = (await fetchSettings()).settings.approval_gate;
          if (config?.enabled) { setGate(config); return; }
        }
        if (!active.current) return;
        setGate(undefined);
        const result = await requestContextWorkspace("workspace-grant", {
          action: "connect_cluster_peers", scope_id: scope, network_id: network, epoch, routes,
        }, proof);
        const approvals = result.approvals;
        if (!Array.isArray(approvals) || approvals.length !== 2 ||
            typeof result.expires_at !== "string" || !(Date.parse(result.expires_at) > Date.now()) ||
            !approvals.every((a, i) => matchesNetwork(a?.binding, network) &&
              a.binding.recipient_key_id === routes[i].key_id && typeof a.status?.message_id === "string")) {
          throw new Error();
        }
        permission = { approvals, expires_at: result.expires_at };
        setPending(permission);
      }
      if (!active.current) return;
      const results = await Promise.allSettled(permission.approvals.map(async ({ binding, status }) => {
        const result = await submitAgentNetworkHookEffect({ effect: "Submit", binding });
        if (!result || typeof result !== "object" || !("dispatch" in result) ||
            result.review.decision !== "allow" || result.dispatch?.message_id !== status.message_id ||
            result.dispatch.state === "expired") throw new Error();
        return result.dispatch.state;
      }));
      if (results.some(r => r.status === "rejected")) throw new Error();
      setStatus(results.every(r => r.status === "fulfilled" && r.value === "peer_verified")
        ? "Both invitations arrived. Confirm the other agent in each private chat."
        : "Permissions sent. Each agent needs to check its inbox.");
    } catch {
      setError(permission ? "Guard couldn’t confirm both deliveries. Retry to check the same permissions."
        : "Guard couldn’t confirm permission. Check the project and both agents, then try again.");
    } finally { setBusy(false); }
  }

  return <details className="rounded-xl border border-slate-200 px-3">
    <summary className="cursor-pointer py-3 font-medium">Let {names} ask each other</summary>
    <div className="space-y-2 pb-3">
      <p>{detail}</p>
      <p>Send the invitations first, then confirm the other agent in each private chat.</p>
      <InboxChecks network={network} direct />
      {expired ? <p>Permission ended.</p> : pending && <p>Ends at {new Date(pending.expires_at).toLocaleTimeString()}.</p>}
      {status && !expired && <p role="status">{status}</p>}
      {error && <p role="alert">{error}</p>}
      {!scope && <p role="status">Choose a sending project above to allow direct questions.</p>}
      {scope && epoch == null && <p role="status">Waiting for Guard to verify both memberships.</p>}
      <ActionButton variant="outline" disabled={busy || !!gate || !scope || epoch == null} onClick={() => void connect()}>
        {busy ? "Checking…" : pending && !expired ? error ? "Retry delivery" : "Check delivery" : "Allow for one hour"}
      </ActionButton>
    </div>
    {gate && <SettingsSaveProofModal open mode="verify-save" gate={gate}
      title="Allow direct questions" detail={detail} confirmLabel="Allow for one hour"
      pending={busy} error={null} onCancel={() => setGate(undefined)} onConfirm={proof => void connect(proof)} />}
  </details>;
}
