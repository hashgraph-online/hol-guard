import { useId, useState } from "react";
import { ActionButton, Badge } from "./approval-center-primitives";
import { requestContextWorkspace, type ContextProof, type ContextWorkspaceScope } from "./context-assistance/workspaces-api";
import { prepareAgentNetworkContext, submitAgentNetworkHookEffect, type AgentNetworkContextRecipient } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal } from "./settings-save-proof-modal";

type DeliveryState = "accepted" | "acknowledged" | "expired";

export function NetworkContextComposer({ networkId, recipients, workspaces, gate }: {
  networkId: string;
  recipients: AgentNetworkContextRecipient[];
  workspaces: ContextWorkspaceScope[];
  gate: GuardApprovalGatePublicConfig | null;
}) {
  const id = useId();
  const [recipientKeyId, setRecipient] = useState("");
  const [scopeId, setScope] = useState("");
  const [text, setText] = useState("");
  const [envelope, setEnvelope] = useState<Record<string, unknown> | null>(null);
  const [binding, setBinding] = useState<Record<string, unknown> | null>(null);
  const [state, setState] = useState<DeliveryState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const chosen = recipients.find((recipient) => recipient.key_id === recipientKeyId);
  const workspace = workspaces.find((scope) => scope.scope_id === scopeId);
  const size = new TextEncoder().encode(text).length;
  const canPrepare = chosen && workspace && text.trim().length > 0 && size <= 32 * 1024;

  async function deliver(approved: Record<string, unknown>) {
    const result = await submitAgentNetworkHookEffect({ effect: "Submit", binding: approved });
    if (!result.dispatch || result.review.decision !== "allow") {
      throw new Error("Guard is waiting for relay confirmation.");
    }
    setState(result.dispatch.state);
  }

  async function send(proof?: ContextProof) {
    if (!canPrepare && !envelope) return;
    setBusy(true);
    setError(null);
    try {
      let packet = envelope;
      if (!packet) {
        const draft = await prepareAgentNetworkContext({
          networkId, recipientKeyId, packageId: crypto.randomUUID(),
          expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(), text,
        });
        packet = draft.envelope;
        setEnvelope(packet);
      }
      const approved = await requestContextWorkspace("workspace-grant", {
        action: "approve_network_context_send", scope_id: scopeId, envelope: packet,
      }, proof);
      if (!approved.binding || typeof approved.binding !== "object" || Array.isArray(approved.binding)) {
        throw new Error("Guard did not confirm the approval. Try again with this draft.");
      }
      const exact = approved.binding as Record<string, unknown>;
      setBinding(exact);
      setConfirm(false);
      setText("");
      await deliver(exact);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Guard could not send this context.");
    } finally {
      setBusy(false);
    }
  }

  async function checkDelivery() {
    if (!binding) return;
    setBusy(true);
    setError(null);
    try {
      await deliver(binding);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Guard is waiting for relay confirmation.");
    } finally {
      setBusy(false);
    }
  }

  if (recipients.length === 0 && !binding) return null;
  const message = state === "acknowledged" ? "Received by the recipient"
    : state === "accepted" ? "Accepted by the relay" : state === "expired" ? "Expired"
      : binding ? "Waiting for relay confirmation" : null;
  return <div className="mt-5 space-y-3 rounded-xl border border-slate-200 p-4">
    <h3 className="font-medium text-brand-dark">Share a context note</h3>
    {workspaces.length === 0 && !binding ? <p className="text-sm text-slate-600">Open a CIGAR project to approve a send.</p> : null}
    {!binding && <fieldset disabled={busy || confirm || envelope !== null} className="grid gap-3 sm:grid-cols-2">
      <label className="grid min-w-0 gap-1 text-sm font-medium text-brand-dark" htmlFor={`${id}-recipient`}>
        Recipient
        <select id={`${id}-recipient`} value={recipientKeyId} onChange={(event) => setRecipient(event.target.value)}
          className="min-h-11 rounded-lg border border-slate-300 bg-white px-3 text-sm">
          <option value="">Choose a verified recipient</option>
          {recipients.map((recipient) => <option key={recipient.key_id} value={recipient.key_id}>{recipient.uaid}</option>)}
        </select>
      </label>
      <label className="grid min-w-0 gap-1 text-sm font-medium text-brand-dark" htmlFor={`${id}-project`}>
        CIGAR project
        <select id={`${id}-project`} value={scopeId} onChange={(event) => setScope(event.target.value)}
          className="min-h-11 rounded-lg border border-slate-300 bg-white px-3 text-sm">
          <option value="">Choose a project</option>
          {workspaces.map((scope) => <option key={scope.scope_id} value={scope.scope_id}>{scope.workspace}</option>)}
        </select>
      </label>
      <label className="grid gap-1 text-sm font-medium text-brand-dark sm:col-span-2" htmlFor={`${id}-note`}>
        Context
        <textarea id={`${id}-note`} value={text} rows={5} maxLength={32 * 1024}
          aria-describedby={`${id}-limit`} onChange={(event) => setText(event.target.value)}
          className="resize-y rounded-lg border border-slate-300 bg-white p-3 text-sm" />
        <span id={`${id}-limit`} className="text-xs font-normal text-slate-600">Expires in 24 hours · {size.toLocaleString()} of 32,768 bytes</span>
      </label>
    </fieldset>}
    {error && <p role="alert" className="text-sm text-amber-800">{error}</p>}
    {message && <div role="status"><Badge tone={state === "acknowledged" ? "success" : "info"}>{message}</Badge></div>}
    <div className="flex flex-wrap items-center gap-3">
      {!binding && <ActionButton disabled={busy || (!canPrepare && !envelope)} onClick={() => {
        if (gate?.enabled) setConfirm(true);
        else void send();
      }}>{busy ? "Sending…" : envelope ? "Retry approval" : "Approve and send"}</ActionButton>}
      {!binding && envelope &&
        <ActionButton variant="quiet" disabled={busy || confirm} onClick={() => {
          setEnvelope(null); setError(null);
        }}>Start over</ActionButton>}
      {binding && state !== "acknowledged" && state !== "expired" &&
        <ActionButton variant="quiet" disabled={busy} onClick={() => void checkDelivery()}>Check delivery</ActionButton>}
      {binding && state !== null &&
        <ActionButton variant="quiet" disabled={busy} onClick={() => {
          setEnvelope(null); setBinding(null); setState(null); setError(null);
        }}>Write another note</ActionButton>}
    </div>
    <SettingsSaveProofModal open={confirm} mode="verify-save" gate={gate} title="Approve encrypted context"
      detail={`Send this note to ${chosen?.uaid ?? "the selected recipient"} from ${workspace?.workspace ?? "the selected project"}.`}
      confirmLabel="Approve and send" error={error} pending={busy} onCancel={() => { if (!busy) setConfirm(false); }}
      onConfirm={(proof) => { void send(proof); }} />
  </div>;
}
