import { useEffect, useId, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { fetchWithGuardAuth, type AgentNetworkContextRecipient, type AgentNetworkLocalStatus } from "./guard-api";
import type { GuardCloudUserProfile } from "./guard-types";
import { NetworkEnrollmentPanel } from "./network-enrollment";
import { CopyValue, TransferInput } from "./network-transfer";
import { useNetworkDraft } from "./use-network-draft";

const validCard = (value: string) => /^[A-Za-z0-9_-]{1,2048}$/.test(value);

export function ConnectDevices({ onConnect }: { onConnect: () => void }) {
  return <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-blue-200 bg-white p-3 text-sm text-slate-700">
    <p>This device can’t send notes yet. Connect both devices to share encrypted notes.</p>
    <ActionButton variant="outline" onClick={onConnect}>Connect devices</ActionButton>
  </div>;
}

export function NetworkMessaging({ network, startSetup, recipients, refresh, cloudProfile, status }: {
  startSetup?: boolean;
  network: string; recipients?: AgentNetworkContextRecipient[]; refresh: () => Promise<boolean>;
  cloudProfile?: GuardCloudUserProfile | null;
  status?: AgentNetworkLocalStatus;
}) {
  const id = useId();
  const [local, setLocal] = useState("");
  const [peer, setPeer] = useState("");
  const [comparison, setComparison] = useState("");
  const [receipt, setReceipt] = useState("");
  const [other, setOther] = useState("");
  const [saved, setSaved] = useState("");
  const [error, setError] = useState("");
  const [profile, setProfile] = useState(false);
  const [checked, setChecked] = useState(false);
  const [busy, setBusy] = useState(false);
  useNetworkDraft(busy || (!!local && !saved));

  function clear() {
    setReceipt(""); setOther("");
    setLocal(""); setPeer(""); setComparison(""); setSaved(""); setError(""); setProfile(false);
  }

  async function run(action: "start" | "review" | "confirm" | "finish") {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const response = await fetchWithGuardAuth("/v1/agent-network/setup-messaging", {
        method: "POST", headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(15_000),
        body: JSON.stringify({ action, network_id: network,
          ...(action !== "start" && { local, peer }),
          ...((action === "confirm" || action === "finish") && { comparison }),
          ...(action === "finish" && { local_receipt: receipt, receipt: other }) }),
      });
      const data = await response.json();
      if (!response.ok) {
        if (data.error === "broker_pairing_required") {
          clear();
          setProfile(true);
          if (profile) setError("Guard couldn’t find this Cluster’s messaging connection. Check that you connected the same profile you used to join.");
        } else if (data.error === "network_membership_route_invalid") {
          setError("Guard couldn’t add this device without changing existing connections. Check both profiles.");
        } else if (data.error === "network_contact_invalid") {
          setOther("");
          setError("Check that both devices have the latest Cluster updates. Start over on both devices if either card is more than ten minutes old.");
        } else throw new Error();
      } else if (action === "start" && typeof data.card === "string" && validCard(data.card)) {
        setProfile(false);
        setLocal(data.card);
      } else if (action === "review" && typeof data.comparison === "string" && /^[a-f0-9]{64}$/.test(data.comparison)) {
        setComparison(data.comparison);
      } else if (action === "confirm" && typeof data.receipt === "string" && /^[A-Za-z0-9_-]{86}$/.test(data.receipt)) {
        setReceipt(data.receipt);
      } else if (action === "finish" && data.connected === true && typeof data.peer === "string" && data.peer) {
        setSaved(data.peer);
        refresh();
      } else throw new Error();
    } catch {
      setError("Guard couldn’t confirm this step. Check your connection and try again.");
    } finally {
      setBusy(false);
    }
  }

  // Consume the Overview click once, including when StrictMode replays effects.
  const started = useRef(false);
  useEffect(() => {
    if (!startSetup || started.current) return;
    started.current = true;
    void run("start");
  }, [startSetup]);

  const enroll = profile && status?.enrollment_available && status?.enrollment_auth === "cloud_dpop_v1";
  const recipientExists = recipients?.some(r => r.key_id === saved);
  return <div className="my-3 space-y-3 text-sm text-slate-700">
    {!local && <>
      {!profile && <ActionButton variant="outline" disabled={busy} onClick={() => void run("start")}>Set up messaging</ActionButton>}
      {enroll && <NetworkEnrollmentPanel refreshCluster={refresh} inactive={busy} scope={network} status={status} suggestion={cloudProfile?.display_name ?? undefined}
        signInFirst={cloudProfile === null ? "required" : cloudProfile === undefined ? "offer" : undefined}
        continueMessaging={() => { if (!busy) void run("start"); }} />}
      {profile && !enroll && <div role="status">
          <p>You’re still a member. {checked && !busy
            ? "Messaging is still unavailable on this device."
            : "This build can’t connect a new device for messaging."} Update Guard to a signed alpha with messaging enabled, then return to Shared context. You won’t need another invite.</p>
          <ActionButton variant="quiet" disabled={busy} onClick={async () => {
            setBusy(true);
            setChecked(await refresh());
            setBusy(false);
          }}>{busy ? "Checking availability…" : "Check availability"}</ActionButton>
        </div>}
    </>}
    {local && receipt && <>
      <p>Share your approval privately with the other device before closing this step.</p>
      <CopyValue id="cluster-approval" label="Your approval" value={receipt} />
      {saved && <>
        {recipientExists
          ? <p role="status">This device is ready. Finish on the other device before sending a note.</p>
          : <><p role="status">Checking your recipient list…</p><ActionButton onClick={refresh}>Check again</ActionButton></>}
        <ActionButton variant="quiet" onClick={clear}>Done</ActionButton>
      </>}
      {!saved && <>
        <TransferInput id={id} label="Other device’s approval" limit={128} value={other}
          disabled={busy} onChange={value => { setOther(value.trim()); setError(""); }} />
        <ActionButton disabled={busy || other === receipt || !/^[A-Za-z0-9_-]{86}$/.test(other)} onClick={() => void run("finish")}>Connect this device</ActionButton>
        <ActionButton variant="quiet" disabled={busy} onClick={clear}>Cancel setup</ActionButton>
      </>}
    </>}
    {local && !receipt && <>
      <h3 tabIndex={-1} ref={node => { if (node && document.activeElement === document.body) node.focus(); }} className="font-semibold">Exchange contact cards</h3>
      <p>Open Set up messaging on both devices. Send each other a card privately within ten minutes. It includes your messaging address.</p>
      <CopyValue id="cluster-contact" label="Contact card" value={local} />
      {!comparison ? <>
        <TransferInput id={id} label="Other device’s contact card" limit={2048} value={peer}
          disabled={busy} onChange={value => { setPeer(value.trim()); setError(""); }} />
        <ActionButton disabled={busy || !validCard(peer) || local === peer} onClick={() => void run("review")}>Check cards</ActionButton>
      </> : <>
        <p>Compare all groups on both screens in person or on a trusted call. Only confirm on both devices if they match.</p>
        <p role="status" className="select-all rounded-xl bg-blue-50 p-3 font-mono text-base text-brand-dark">{comparison.match(/.{8}/g)?.join(" ")}</p>
        <ActionButton disabled={busy} onClick={() => void run("confirm")}>Codes match · Approve</ActionButton>
      </>}
      <ActionButton variant="quiet" disabled={busy} onClick={clear}>Cancel setup</ActionButton>
    </>}
    {busy && <p role="status">Checking connection…</p>}
    {error && <p role="alert">{error}</p>}
  </div>;
}
