import { useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { ConnectGuardCloudButton } from "./connect-guard-cloud-button";
import { profileLabels } from "./network-choice-labels";
import { connectPrivateInbox, deviceProfiles, NetworkConsentRequired, NetworkSelectionChanged, type DeviceProfilePage } from "./network-enrollment-api";
import { enrollmentError } from "./network-enrollment-copy";

export function PrivateInbox({ network, device, suggestion, inactive, signIn, done }: {
  network: string; device: string; suggestion?: string; inactive?: boolean; signIn: boolean; done: () => void;
}) {
  const [consent, setConsent] = useState(signIn);
  const [page, setPage] = useState<DeviceProfilePage>();
  const [selected, select] = useState("");
  const [draft, rename] = useState<string>();
  const name = draft ?? (suggestion && !suggestion.includes("@") && suggestion.length <= 80 ? suggestion.trim() : "");
  const [revision, reload] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const version = useRef(0);
  const approved = page?.profiles.filter(p => p.thisDevice) ?? [];
  const first = page?.profiles.length === 0;
  const label = profileLabels(approved);

  useEffect(() => {
    if (inactive || consent) return;
    const id = ++version.current;
    setError("");
    setBusy(false);
    setPage(undefined);
    deviceProfiles({ action: "list" }).then(result => {
      if (id !== version.current) return;
      setPage(result);
      select(result.profiles.find(p => p.thisDevice)?.id ?? "");
    }).catch(reason => {
      if (id !== version.current) return;
      if (reason instanceof NetworkConsentRequired) setConsent(true);
      else setError(enrollmentError(reason, false));
    });
    return () => { version.current++; };
  }, [inactive, consent, revision]);

  async function connect() {
    if (!page || busy || inactive) return;
    const id = version.current;
    setBusy(true);
    setError("");
    try {
      const current = first ? await deviceProfiles({ action: "setup", scope: page.scope, name: name.trim() }) : page;
      if (id !== version.current) return;
      if (first && current.profiles[0].name !== name.trim()) {
        setPage(current);
        select(current.profiles[0].id);
        setError("Your profile changed. Check the name and connect again.");
        return;
      }
      await connectPrivateInbox(current, first ? current.profiles[0].id : selected, network, device);
      if (id === version.current) done();
    } catch (reason) {
      if (id !== version.current) return;
      if (reason instanceof NetworkConsentRequired) setConsent(true);
      else if (reason instanceof NetworkSelectionChanged) {
        setPage(undefined);
        setError("Your profile or device access changed. Refresh to check who you’re connecting as.");
      } else setError(enrollmentError(reason, false));
    } finally {
      if (id === version.current) setBusy(false);
    }
  }

  return <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 text-sm">
    <h3 className="font-semibold text-brand-dark">Private messaging</h3>
    <p>Send and receive encrypted messages on this device. Your profile stays out of the public directory.</p>
    {consent ? <ConnectGuardCloudButton networkEnrollment label="Continue with Guard Cloud" onConnected={() => setConsent(false)} />
      : !page ? !error && <p role="status">Checking your profile…</p>
      : !first && !approved.length ? <p>Open Profiles in the Agents tab and request approval from a device you’ve already connected.</p>
      : <form className="space-y-3" onSubmit={event => { event.preventDefault(); void connect(); }}>
        {first ? <label className="block">Your name in Clusters
          <input className="mt-1 block w-full rounded-lg border p-2" autoComplete="name" required maxLength={80}
            disabled={busy} value={name} onChange={event => rename(event.target.value)} /></label>
          : approved.length === 1 ? <p>Connect as <strong>{approved[0].name}</strong></p>
          : <label>Profile <select disabled={busy} value={selected} onChange={event => select(event.target.value)}>
            {approved.map(p => <option key={p.id} value={p.id}>{label(p)}</option>)}
          </select></label>}
        <ActionButton type="submit" disabled={inactive || busy || (first ? !name.trim() : !selected)}>
          {busy ? "Connecting…" : "Connect this device"}
        </ActionButton>
      </form>}
    {error && <p role="alert">{error}</p>}
    {!consent && ((!page && error) || (page && !first && !approved.length)) &&
      <ActionButton variant="quiet" onClick={() => reload(n => n + 1)}>Refresh profile</ActionButton>}
  </section>;
}
