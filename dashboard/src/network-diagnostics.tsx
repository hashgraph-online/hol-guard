import { useEffect, useState } from "react";
import QRCode from "react-qr-code";
import { clusterJoinLink, NetworkMembershipUpdateHistory } from "./network-pairing";
import { ActionButton } from "./approval-center-primitives";
import { RowSummary } from "./network-page";
import { clusterDevices, removeClusterDevice, type AgentNetworkLocalStatus, type ClusterDevice } from "./guard-api";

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
  const [open, setOpen] = useState(false);
  const [message, setMessage] = useState("");
  return <details open={(network.can_invite && network.mls_epoch_update_required) || undefined}
    onToggle={event => setOpen(event.currentTarget.open)} className="group/row border-b border-brand-dark/10 text-sm text-brand-dark [&[open]]:pb-5">
    <RowSummary title={network.can_invite ? "Security and devices" : "My device code"}
      detail={network.can_invite ? "Compare device codes, remove a device or refresh keys." : "Compare this code with the owner to confirm your device."} />
    {message && <p role="status" className="mt-3">{message}</p>}
    {open && <DeviceList key={network.mls_epoch} network={network} onResult={text => {
      setMessage(text);
      onRekey();
    }} />}
    {network.can_invite && <>
    <NetworkMembershipUpdateHistory key={network.mls_epoch} networkId={network.network_id}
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
    </>}
  </details>;
}

function DeviceList({ network, onResult }: {
  network: NonNullable<Input["network"]>; onResult: (text: string) => void;
}) {
  const [devices, setDevices] = useState<Awaited<ReturnType<typeof clusterDevices>>>();
  const [failed, setFailed] = useState(false);
  const [target, setTarget] = useState<ClusterDevice>();
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let current = true;
    clusterDevices(network.network_id).then(value => {
      if (current) setDevices(value);
    }, () => { if (current) setFailed(true); });
    return () => { current = false; };
  }, [network.network_id]);
  if (failed || (devices && devices.epoch !== network.mls_epoch)) {
    return <p role="alert">Refresh Guard to check the current devices before making changes.</p>;
  }
  if (!devices) return <p role="status">Checking devices…</p>;
  const code = (value: string) => <code className="block select-all">{value.match(/.{4}/g)?.join(" ")}</code>;
  return <div className="mt-3 space-y-3">
    <div>This device{code(devices.local)}</div>
    {network.can_invite && (devices.peers.length ? <>
      <p>Compare each code with My device code on the other computer. Only remove a device you can identify.</p>
      {devices.peers.map(peer => <div key={peer.code} role="group" aria-label={`Device ending in ${peer.code.slice(-4)}`} className="rounded-lg bg-white p-3">
        {code(peer.code)}
        {target === peer ? <>
          <p className="my-2">Remove this device from the Cluster? It can still read past messages. Other devices need the latest membership update before sharing again.</p>
          <ActionButton disabled={busy} onClick={() => setTarget(undefined)}>Keep device</ActionButton>
          <ActionButton variant="outline" disabled={busy} onClick={async () => {
            setBusy(true);
            try {
              await removeClusterDevice(network.network_id, devices.epoch, peer);
              onResult(devices.peers.length === 1 ? "Device removed. Only this device can read new messages."
                : "Device removed. Share the latest update from Recent membership updates with remaining members.");
            } catch {
              setFailed(true);
              onResult("Guard couldn’t confirm removal. Check the device list before trying again.");
            }
          }}>{busy ? "Removing…" : "Confirm removal"}</ActionButton>
        </> : <ActionButton variant="quiet" disabled={busy} onClick={() => setTarget(peer)}>Remove device</ActionButton>}
      </div>)}
    </> : <p>Only this device has access.</p>)}
  </div>;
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
  return <details className="group/row border-b border-brand-dark/10 text-sm text-brand-dark [&[open]]:pb-5" onToggle={event => {
    if (!event.currentTarget.open) setCopy(undefined);
  }}>
    <RowSummary title="Technical details" detail="A short local status you can copy when you ask for help." />
    <p className="text-slate-600">Only the local status below is copied. Nothing is sent to support.</p>
    <pre className="my-3 select-all whitespace-pre-wrap break-all rounded-lg bg-surface-1 p-3 text-xs">{report}</pre>
    <ActionButton variant="outline" onClick={() => void copyReport()}>Copy diagnostics</ActionButton>
    <span className="ml-2" role="status">{copy?.report === report ? copy.message : ""}</span>
  </details>;
}
