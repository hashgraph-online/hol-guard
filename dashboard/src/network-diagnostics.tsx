import { useState } from "react";
import QRCode from "react-qr-code";
import { clusterJoinLink, NetworkMembershipUpdateHistory } from "./network-pairing";
import { ActionButton } from "./approval-center-primitives";
import type { AgentNetworkLocalStatus } from "./guard-api";

type Input = {
  status: AgentNetworkLocalStatus | null;
  unavailable: boolean;
  scoped: boolean;
  network?: NonNullable<AgentNetworkLocalStatus["local_networks"]>[number];
};

export function ClusterSecurity({ network, onRekey }: {
  network: NonNullable<Input["network"]>;
  onRekey: () => void;
}) {
  return <details open={network.mls_epoch_update_required || undefined} className="mt-4 text-sm text-brand-dark">
    <summary className="cursor-pointer font-medium">Security and devices</summary>
    <NetworkMembershipUpdateHistory networkId={network.network_id}
      rekeyEpoch={network.mls_epoch} rekeyRequired={network.mls_epoch_update_required} onRekey={onRekey} />
    <details className="mt-4" onToggle={event => {
      // Keep the whole code clear of fixed navigation without moving keyboard focus.
      if (event.currentTarget.open) event.currentTarget.scrollIntoView({ block: "center" });
    }}>
      <summary className="cursor-pointer font-medium">Open the join screen on another device</summary>
      <div className="mt-3 inline-block rounded-lg bg-white p-3">
        <QRCode value={clusterJoinLink} size={128} aria-label="Open the Guard Desktop join screen" />
      </div>
    </details>
  </details>;
}

function keyState(network: NonNullable<Input["network"]>) {
  if (network.mls_epoch_update_required) return "refresh_required";
  return Number.isSafeInteger(network.mls_epoch) ? "epoch_present" : "unknown";
}

export function keyStatus(network: NonNullable<Input["network"]>) {
  switch (keyState(network)) {
    case "refresh_required": return "Keys need an update.";
    case "epoch_present": return null;
    default: return "Key status unavailable.";
  }
}

// Emit only fixed categories. Never spread response data, route strings or errors.
export function networkReport({ status, unavailable, scoped, network }: Input) {
  let local = "available";
  if (unavailable) local = "status_unavailable";
  else if (!status) local = "checking";
  else if (!status.enabled) local = "disabled";
  else if (status.recovery_required) local = "recovery_required";
  else if (scoped && !network) local = "membership_unavailable";
  const active = local === "available";
  const keys = active && scoped && network ? keyState(network) : "unknown";
  return JSON.stringify({
    schema: "guard.network.diagnostics.v1",
    local,
    scope: scoped ? "network" : "device",
    keys,
    enrollment: active && status?.enrollment_auth === "cloud_dpop_v1" ? "cloud_dpop_v1" : "unknown",
  }, null, 2);
}

export function NetworkDiagnostics(props: Input) {
  const report = networkReport(props);
  const [copy, setCopy] = useState<{ report: string; message: string }>();
  async function copyReport() {
    try {
      await navigator.clipboard.writeText(report);
      setCopy({ report, message: "Diagnostics copied." });
    } catch {
      setCopy({ report, message: "Select the report above and copy it manually." });
    }
  }
  return <details className="mt-5 text-sm text-slate-700" onToggle={event => {
    if (!event.currentTarget.open) setCopy(undefined);
  }}>
    <summary className="cursor-pointer font-medium">Technical details</summary>
    <p className="mt-2">Only the local status below is copied. Nothing is sent to support.</p>
    <pre className="my-3 select-all whitespace-pre-wrap break-all rounded-lg bg-slate-50 p-3 text-xs">{report}</pre>
    <ActionButton variant="outline" onClick={() => void copyReport()}>Copy diagnostics</ActionButton>
    <span className="ml-2" role="status">{copy?.report === report ? copy.message : ""}</span>
  </details>;
}
