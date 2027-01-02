import { useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { requestContextWorkspace, type ContextProof } from "./context-assistance/workspaces-api";
import { prepareAgentNetworkContext, submitAgentNetworkHookEffect, type AgentNetworkContextRecipient } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { matchesNetwork } from "./network-note-draft";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";

function readMessage(raw: string) {
  try {
    const value = JSON.parse(raw);
    if ((value.kind === "question" || value.kind === "answer") &&
        typeof value.from === "string" && typeof value.message === "string") {
      return { from: String(value.from), message: String(value.message), kind: String(value.kind) };
    }
  } catch { /* Unreadable messages stay private. */ }
  return null;
}

export function PeerReview({ raw, agent, ticket, expires, recipient, network, epoch, gate, refresh, scope }: {
  raw: string; agent: string; ticket: string; expires: string; recipient: AgentNetworkContextRecipient;
  network: string; epoch?: number | null; gate: GuardApprovalGatePublicConfig | null;
  refresh: () => void; scope?: string;
}) {
  const [choice, choose] = useState<"allow" | "decline" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, pending] = useState(false);
  const [sent, setSent] = useState(false);
  const live = useRef(false);
  const sending = useRef(false);
  useEffect(() => {
    live.current = true;
    return () => { live.current = false; };
  }, []);
  const item = readMessage(raw);
  if (!item) return <p>Guard couldn’t read this message. It stays private.</p>;
  async function send(proof: ContextProof) {
    if (!choice || !scope || sending.current || sent || epoch == null) return;
    sending.current = true;
    pending(true);
    setError(null);
    try {
      const { envelope } = await prepareAgentNetworkContext({
        disclosure: "peer-release-v1", networkId: network, recipientKeyId: recipient.key_id,
        packageId: "decision-" + ticket, expiresAt: expires, text: choice,
      });
      if (!live.current) return;
      if (envelope.epoch !== epoch || envelope.network_id !== network || envelope.recipient_key_id !== recipient.key_id ||
          typeof envelope.message_id !== "string" || Date.parse(expires) <= Date.now()) throw new Error();
      const approval = await requestContextWorkspace("workspace-grant", {
        action: "approve_network_context_send", scope_id: scope, recipient_uaid: recipient.uaid, envelope,
      }, proof);
      if (!live.current) return;
      if (!matchesNetwork(approval.binding, network) || approval.binding.recipient_key_id !== recipient.key_id ||
          (approval.status as { message_id?: unknown } | undefined)?.message_id !== envelope.message_id) throw new Error();
      const result = await submitAgentNetworkHookEffect({ effect: "Submit", binding: approval.binding });
      if (!result || result === "rate_limited" || "unavailableVersion" in result ||
          result.review?.decision !== "allow" || result.dispatch?.message_id !== envelope.message_id ||
          !["accepted", "acknowledged", "peer_verified"].includes(String(result.dispatch?.state))) throw new Error();
      setSent(true);
      choose(null);
    } catch {
      setError("Guard couldn’t confirm your decision. Check pending sends before retrying.");
    } finally {
      sending.current = false;
      pending(false);
      refresh();
    }
  }
  if (sent) return <p role="status">Decision sent. {agent} will check on its next visit.</p>;
  const title = choice === "allow" ? "Let " + agent + " read this message?" : "Decline this message?";
  return <div className="mt-3 space-y-3 text-sm">
    <p><bdi>{agent}</bdi> received a {item.kind === "answer" ? "reply" : "question"} from <bdi>{item.from}</bdi>.</p>
    <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-50 p-3" dir="auto">{item.message}</pre>
    <p>{agent} could follow instructions in this message using its connected tools. Only share it if you trust the contents.</p>
    {!scope || epoch == null ? <p>Check the Cluster connection and choose a project above to respond.</p> :
      <div className="flex gap-2">
        <ActionButton disabled={busy} onClick={() => choose("allow")}>Let {agent} read it</ActionButton>
        <ActionButton disabled={busy} variant="quiet" onClick={() => choose("decline")}>Decline</ActionButton>
      </div>}
    <SettingsSaveProofModal open={!!choice} mode="verify-save" gate={gate} title={title}
      detail="This decision applies only to the message you just reviewed."
      confirmLabel={choice === "allow" ? "Allow once" : "Decline"} pending={busy} error={error}
      onCancel={() => { if (!busy) { choose(null); setError(null); } }}
      onConfirm={proof => void send(proof)} />
  </div>;
}
