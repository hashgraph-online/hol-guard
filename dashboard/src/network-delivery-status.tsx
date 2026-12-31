import { ActionButton, Badge } from "./approval-center-primitives";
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

export function pendingLabel(send: AgentNetworkPendingContextSend) {
  if (send.state === "accepted") return deliveryLabels.accepted;
  if (send.can_cancel === true) return "Waiting to send";
  return "Waiting for send confirmation";
}

export function DeliveryCard({ message, receipt, state, expiresAt, unavailable, proposals, name }: {
  message: string;
  receipt: Pick<AgentNetworkPendingContextSend, "binding" | "message_id">;
  state: AgentNetworkDeliveryState | null;
  expiresAt: string;
  unavailable: boolean;
  proposals: AgentNetworkContextProposal[];
  name: string;
}) {
  const reply = proposals.find(p => p.verified_source?.ciphertext_digest &&
    p.verified_source.network_id === receipt.binding.network_id &&
    p.verified_source.sender_key_id === receipt.binding.recipient_key_id &&
    p.package.disclosure_class === "answer-v1" && p.package.package_id === "answer-" + receipt.message_id &&
    p.contains_local_evidence && p.state === "quarantined" && Date.parse(p.package.expires_at) > Date.now());
  const digest = reply?.verified_source?.ciphertext_digest;
  if (digest) return <div className="flex flex-wrap items-center gap-2">
    <p role="status" className="break-all font-medium">Reply from <bdi>{name}</bdi></p>
    <ActionButton variant="quiet" onClick={() => document.getElementById("cluster-reply-" + digest)?.focus()}>
      Go to reply
    </ActionButton>
  </div>;
  return <div role="status" aria-atomic="true">
    <p className="mb-2 break-all text-sm">To <bdi>{name}</bdi></p>
    <Badge tone={state === "peer_verified" ? "success" : "info"}>{message}</Badge>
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
        {state === "peer_verified" && "The receiving device signed a receipt for this message. It may still be unread."}
        {state === "accepted" && "Waiting for the receiving device to confirm delivery. You can leave this screen and check again later."}
        {state === "acknowledged" && "Guard could not verify a receipt from the receiving device."}
        {state !== "accepted" && " Guard cannot tell whether the app opened this message."}
        {" "}Saving context and running work require separate approval.
      </p>
    </>}
    {!unavailable && (state === null || state === "accepted") && <DeliveryDeadline value={expiresAt} />}
  </div>;
}
