import type { AgentNetworkDeliveryState, AgentNetworkPendingContextSend } from "./guard-api";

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
