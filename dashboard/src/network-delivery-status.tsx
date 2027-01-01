import { ActionButton, Badge } from "./approval-center-primitives";
import { useExpired } from "./network-transfer";
import type { AgentNetworkContextProposal, AgentNetworkDeliveryState, AgentNetworkPendingContextSend } from "./guard-api";

export const deliveryLabels: Record<AgentNetworkDeliveryState, string> = {
  accepted: "Sent · waiting for the device",
  acknowledged: "Device receipt unverified",
  peer_verified: "Delivery verified",
  expired: "Expired",
};

export function DeliveryDeadline({ value }: { value?: string }) {
  if (!value || !Number.isFinite(Date.parse(value))) return null;
  return <p className="text-sm text-slate-600">
    Delivery deadline · <time dateTime={value}>{new Date(value).toLocaleString()}</time>
  </p>;
}

function PendingLabel({ send }: { send: AgentNetworkPendingContextSend }) {
  const deadline = Date.parse(send.expires_at ?? "");
  const expired = useExpired(deadline);
  if (expired && Number.isFinite(deadline)) return "Deadline passed · check receipt";
  if (send.state === "accepted") return deliveryLabels.accepted;
  if (send.can_cancel === true) return "Waiting to send";
  return "Waiting for send confirmation";
}

export function PendingSends({ sends, answered, recipientName, disabled, check, cancelButton }: {
  sends: AgentNetworkPendingContextSend[];
  answered: { send: AgentNetworkPendingContextSend; reply: AgentNetworkContextProposal }[];
  recipientName: (key: unknown, address: string) => string;
  disabled: boolean;
  check: (send: AgentNetworkPendingContextSend) => void;
  cancelButton: (send: AgentNetworkPendingContextSend) => React.ReactNode;
}) {
  return <>
  {sends.length > 0 && <ul aria-label="Pending context sends" className="space-y-2">
    {sends.map(send => <li key={send.message_id} className="flex flex-wrap items-center gap-2 text-sm">
      <span className="break-all">{recipientName(send.binding.recipient_key_id, send.recipient_uaid)}</span>
      <Badge tone="info"><PendingLabel send={send} /></Badge>
      <DeliveryDeadline value={send.expires_at} />
      <ActionButton variant="quiet" disabled={disabled} onClick={() => check(send)}>
        {send.state === "accepted" ? "Check delivery" : "Resume delivery"}
      </ActionButton>
      {cancelButton(send)}
    </li>)}
  </ul>}
  {answered.length > 0 && <details className="text-sm">
    <summary className="cursor-pointer py-2">Delivery receipts for answered questions</summary>
    <p className="text-slate-600">These agents replied. Checking for a signed receipt won’t send the question again.</p>
    <ul className="divide-y divide-slate-200">
      {answered.map(({ send, reply }) => <li key={send.message_id} className="flex flex-wrap items-center gap-2 py-2">
        <ReplyLink reply={reply} name={recipientName(send.binding.recipient_key_id, send.recipient_uaid)} />
        <ActionButton variant="quiet" disabled={disabled} onClick={() => check(send)}>Check delivery</ActionButton>
      </li>)}
    </ul>
  </details>}
  </>;
}

type Receipt = Pick<AgentNetworkPendingContextSend, "binding" | "message_id">;

export function matchingReply(receipt: Receipt, proposals: AgentNetworkContextProposal[]) {
  return proposals.find(p => p.verified_source?.ciphertext_digest &&
    p.verified_source.network_id === receipt.binding.network_id &&
    p.verified_source.sender_key_id === receipt.binding.recipient_key_id &&
    p.package.disclosure_class === "answer-v1" && p.package.package_id === "answer-" + receipt.message_id &&
    (p.state === "admitted" || (p.state === "quarantined" && p.contains_local_evidence)));
}

function ReplyLink({ reply, name }: { reply: AgentNetworkContextProposal; name: string }) {
  const digest = reply.verified_source?.ciphertext_digest;
  return <div className="flex flex-wrap items-center gap-2">
    <p role="status" className="break-all font-medium">Reply from <bdi>{name}</bdi></p>
    <ActionButton variant="quiet" onClick={() => document.getElementById("cluster-reply-" + digest)?.focus()}>
      Go to reply
    </ActionButton>
  </div>;
}

export function DeliveryCard({ message, receipt, state, expiresAt, unavailable, reply, name }: {
  message: string;
  receipt: Receipt;
  state: AgentNetworkDeliveryState | null;
  expiresAt: string;
  unavailable: boolean;
  reply?: AgentNetworkContextProposal;
  name: string;
}) {
  const afterDeadline = useExpired(Date.parse(expiresAt));
  let status = message;
  if (!unavailable && (state === null || state === "accepted")) {
    if (reply) status = "Replied · device receipt unverified";
    else if (expiresAt && afterDeadline) status = "Deadline passed · check receipt";
  }
  return <div role="status" aria-atomic="true">
    {reply ? <ReplyLink reply={reply} name={name} /> : <p className="mb-2 break-all text-sm">To <bdi>{name}</bdi></p>}
    <Badge tone={state === "peer_verified" ? "success" : "info"}>{status}</Badge>
    {!unavailable && state && state !== "expired" && <>
      <ol aria-label="Delivery progress" className="my-3 flex items-start gap-2 text-xs font-medium text-slate-700">
        {["Encrypted", "Relayed", "Received on device"].map((label, index) => {
          const confirmed = index < 2 || state === "peer_verified";
          return <li key={label} className="min-w-0 flex-1 [overflow-wrap:anywhere]">
            <span aria-hidden className={`mb-1 block h-1 rounded-full motion-safe:transition-colors ${confirmed ? "bg-emerald-600" : "border border-dashed border-slate-500"}`} />
            {label}<span className="sr-only">{confirmed ? " confirmed" : " unverified"}</span>
          </li>;
        })}
      </ol>
      <p className="text-sm text-slate-700">
        {state === "peer_verified" && "The receiving device signed a receipt for this message."}
        {state === "accepted" && !reply && !afterDeadline && "Waiting for the receiving device to confirm delivery. You can leave this screen and check again later."}
        {state === "acknowledged" && "Guard could not verify a receipt from the receiving device."}
        {state !== "accepted" && !reply && " Guard cannot tell whether the app opened this message."}
        {" "}Saving context and running work require separate approval.
      </p>
    </>}
    {!unavailable && (state === null || state === "accepted") && <DeliveryDeadline value={expiresAt} />}
  </div>;
}
