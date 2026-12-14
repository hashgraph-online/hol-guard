import { useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import type { AgentNetworkLocalStatus } from "./guard-api";

type Input = {
  status: AgentNetworkLocalStatus | null;
  unavailable: boolean;
  scoped: boolean;
  network?: NonNullable<AgentNetworkLocalStatus["local_networks"]>[number];
};

// Emit only fixed categories. Never spread response data, route strings or errors.
export function networkReport({ status, unavailable, scoped, network }: Input) {
  const local = unavailable ? "status_unavailable" : !status ? "checking" :
    !status.enabled ? "disabled" : status.recovery_required ? "recovery_required" :
    scoped && !network ? "membership_unavailable" : "available";
  const active = local === "available";
  return JSON.stringify({
    schema: "guard.network.diagnostics.v1",
    local,
    scope: scoped ? "network" : "device",
    keys: !active || !scoped ? "unknown" : network?.mls_epoch_update_required ? "refresh_required" :
      Number.isSafeInteger(network?.mls_epoch) ? "epoch_present" : "unknown",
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
