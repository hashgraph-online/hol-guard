import { useEffect, useId, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { profileDevices, type DeviceAction, type DeviceRequest, type DeviceReview } from "./network-enrollment-api";

function code(id: string) {
  return id.replaceAll("-", "").slice(0, 12).toUpperCase().match(/.{4}/g)?.join(" ");
}

export function ProfileDevices({ scope, profile, refresh, inboxOnly }: {
  inboxOnly?: boolean;
  scope: string; profile: { id: string; name: string; thisDevice: boolean }; refresh: () => void;
}) {
  const [data, setData] = useState<DeviceRequest | DeviceReview>();
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState(false);
  const [confirmed, confirm] = useState("");
  const [now, setNow] = useState(Date.now);
  const title = useRef<HTMLHeadingElement>(null);
  const warning = useId();
  const restore = useRef("");
  const label = (action: string, key: string) => `${action} for ${profile.name}, ${code(key)}`;
  const ticket = useRef(0);
  const { id, thisDevice } = profile;

  async function load(input: DeviceAction) {
    const current = ++ticket.current;
    // The initiating control disappears or becomes disabled during the update.
    title.current?.focus();
    setBusy(true);
    setError(false);
    confirm("");
    try {
      let result = await profileDevices(scope, id, input);
      if (ticket.current !== current) return;
      if ("updated" in result) result = await profileDevices(scope, id, { action: "review_devices" });
      if (ticket.current !== current) return;
      if ("updated" in result || thisDevice !== ("devices" in result)) throw new Error();
      if ("devices" in result) {
        // Never offer a decision between indistinguishable short codes.
        for (const codes of [result.pending.map(r => code(r.requestId)), result.devices.map(d => code(d.id))]) {
          if (new Set(codes).size !== codes.length) throw new Error();
        }
      }
      setData(result);
      setNow(Date.now());
    } catch {
      if (ticket.current === current) {
        setData(undefined);
        setError(true);
      }
    } finally {
      if (ticket.current === current) setBusy(false);
    }
  }

  useEffect(() => {
    void load({ action: thisDevice ? "review_devices" : "request_device" });
    return () => { ticket.current++; };
  }, [scope, id, thisDevice]);

  useEffect(() => {
    if (!data) return;
    const requests = "requestId" in data ? [data] : data.pending;
    const next = Math.min(...requests.map(r => Date.parse(r.expiresAt)).filter(time => time > now));
    if (!Number.isFinite(next)) return;
    const timer = window.setTimeout(() => setNow(Date.now()), Math.min(300000, next - Date.now() + 1));
    return () => window.clearTimeout(timer);
  }, [data, now]);

  const request = data && "requestId" in data ? data : undefined;

  return <div className="min-w-0 basis-full space-y-3">
    <h3 tabIndex={-1} ref={title} className="font-semibold">{thisDevice ? "Linked devices" : "Approve on another device"}</h3>
    <p>{inboxOnly ? "Approval lets this device use only the invited inbox." : "Linked devices can manage this profile. Cluster access and messages stay separate."}</p>
    {busy && <p role="status">Checking devices…</p>}
    {error && <p role="alert">Couldn’t confirm access. Return to profiles and check the current devices before trying again.</p>}
    {request && Date.parse(request.expiresAt) <= now &&
      <p role="status">Code expired. Check your profile before requesting another code.</p>}
    {request && Date.parse(request.expiresAt) > now &&
      <div className="space-y-2 rounded-xl bg-slate-50 p-4">
        <p>On your linked computer, open Clusters → Set up or manage profiles. Choose Devices beside <bdi className="break-all">{profile.name}</bdi>. Allow only if all three groups match.</p>
        <strong className="block font-mono text-xl tracking-wide">{code(request.requestId)}</strong>
        <p>Expires at {new Date(request.expiresAt).toLocaleTimeString()}. Keep this code private.</p>
      </div>}
    {data && "devices" in data && <>
      {data.pending.map(({ requestId, expiresAt }) => <div key={requestId} className="space-y-2 rounded-xl bg-slate-50 p-4">
        <p>Compare with the computer you’re adding. Deny any request you didn’t start.</p>
        <strong className="block font-mono text-xl tracking-wide">{code(requestId)}</strong>
        {Date.parse(expiresAt) <= now ? <p>Expired</p> : <>
          <label className="flex min-h-11 items-center gap-2"><input type="checkbox" disabled={busy}
            aria-label={label("The codes match", requestId)}
            checked={confirmed === requestId} onChange={e => confirm(e.target.checked ? requestId : "")} />The codes match</label>
          <ActionButton aria-label={label("Allow device", requestId)} disabled={busy || confirmed !== requestId}
            onClick={() => void load({ action: "approve_device", request_id: requestId })}>Allow device</ActionButton>
          <ActionButton variant="quiet" aria-label={label("Deny", requestId)} disabled={busy}
            onClick={() => void load({ action: "deny_device", request_id: requestId })}>Deny</ActionButton>
        </>}
      </div>)}
      {data.devices.map(device => <div key={device.id} className="flex flex-wrap items-center gap-2">
        <span>{device.current ? "This computer" : "Other computer"}</span>
        <span className="font-mono">{code(device.id)}</span>
        {!device.current && (confirmed === device.id ? <>
          <p id={warning}>Unlink the other computer from this profile? Its existing Cluster access will remain active.</p>
          <ActionButton autoFocus variant="quiet" aria-label={label("Cancel", device.id)} aria-describedby={warning}
            disabled={busy} onClick={() => { restore.current = device.id; confirm(""); }}>Cancel</ActionButton>
          <ActionButton aria-label={label("Confirm unlink", device.id)} aria-describedby={warning}
            disabled={busy} onClick={() => void load({ action: "remove_device", device_id: device.id })}>Confirm unlink</ActionButton>
        </> : <ActionButton variant="quiet" aria-label={label("Unlink device", device.id)}
          ref={button => {
            if (button && restore.current === device.id) {
              restore.current = "";
              button.focus();
            }
          }}
          disabled={busy} onClick={() => confirm(device.id)}>Unlink device</ActionButton>)}
      </div>)}
      <ActionButton variant="quiet" disabled={busy} onClick={() => void load({ action: "review_devices" })}>Refresh devices</ActionButton>
    </>}
    <ActionButton variant="quiet" disabled={busy} onClick={refresh}>{inboxOnly ? "Back" : thisDevice ? "Back to profiles" : "Check profile access"}</ActionButton>
  </div>;
}
