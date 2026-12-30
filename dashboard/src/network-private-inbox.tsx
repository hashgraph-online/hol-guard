import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { ActionButton } from "./approval-center-primitives";
import { ConnectGuardCloudButton } from "./connect-guard-cloud-button";
import type { AgentNetworkLocalStatus } from "./guard-api";
import { useNetworkDraft } from "./use-network-draft";
import { isDeviceRef, profileLabels, workNameProblem } from "./network-choice-labels";
import { activateRecipient, connectPrivateInbox, deviceProfiles, NetworkInviteProfileMismatch, NetworkConsentRequired, NetworkSelectionChanged, type DeviceProfilePage, type InboxRecipient } from "./network-enrollment-api";
import { enrollmentError } from "./network-enrollment-copy";
import { ProfileDevices } from "./network-profile-devices";

type MessagingProps = {
  children: ReactNode; suggestion?: string; inactive?: boolean; continueLabel?: string;
  refreshCluster?: () => Promise<boolean>;
};

export function MessagingSetup(props: MessagingProps & {
  status: AgentNetworkLocalStatus; scope?: string; continueMessaging?: () => void; signInFirst?: string;
}) {
  const cluster = props.status.local_networks?.find(n => n.network_id === props.scope);
  if (!props.continueMessaging || !props.status.enrollment_available || !cluster ||
      !isDeviceRef(cluster.device_enrollment_ref)) return props.children;
  return <PrivateInbox {...props} key={cluster.network_id + cluster.device_enrollment_ref}
    network={cluster.network_id} device={cluster.device_enrollment_ref}
    signIn={props.signInFirst === "required"} done={props.continueMessaging} />;
}

export function PrivateInbox({ network, device, suggestion, inactive, signIn, done, refreshCluster, continueLabel, children, skip, profilePending, recover }: MessagingProps & {
  network?: string; device: string; signIn: boolean; done: (address?: string) => void;
  skip?: () => void; profilePending?: boolean;
  recover?: () => Promise<string | undefined>;
}) {
  const [listed, showListed] = useState(false);
  const [paired, setPaired] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const problemId = useId();
  const [consent, setConsent] = useState(signIn);
  const [page, setPage] = useState<DeviceProfilePage>();
  const [recipient, setRecipient] = useState<InboxRecipient>();
  const invitation = useRef(false);
  const [requesting, requestApproval] = useState(false);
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

  const problem = workNameProblem(name);
  const needsApproval = page && !first && !approved.length;
  useNetworkDraft(!listed && !paired && (busy || ((!page || first) && !!draft?.trim())));

  const focusOnOpen = Boolean(continueLabel || skip);
  useEffect(() => {
    if (focusOnOpen) heading.current?.focus();
  }, [focusOnOpen]);

  useEffect(() => {
    if (inactive || consent || paired || listed) return;
    const id = ++version.current;
    setError("");
    setBusy(false);
    setPage(undefined);
    setRecipient(undefined);
    requestApproval(false);
    deviceProfiles({ action: "list" }, true).then(result => {
      if (id !== version.current) return;
      if ("recipient_profile_id" in result) {
        invitation.current = true;
        setRecipient(result);
        return;
      }
      if (invitation.current) throw new NetworkConsentRequired();
      setPage(result);
      select(result.profiles.find(p => p.thisDevice)?.id ?? "");
    }).catch(reason => {
      if (id !== version.current) return;
      if (reason instanceof NetworkConsentRequired && invitation.current) setError("Open your Cluster invitation to reconnect this inbox.");
      else if (reason instanceof NetworkConsentRequired) setConsent(true);
      else setError(enrollmentError(reason, false));
    });
    return () => { version.current++; };
  }, [inactive, consent, revision, paired, listed]);

  async function connect() {
    if ((!page && !recipient) || busy || inactive || ((first || recipient) && (!name.trim() || problem))) return;
    let creating = first;
    const id = version.current;
    setBusy(true);
    setError("");
    try {
      if (recipient) {
        const address = await activateRecipient(recipient, name.trim(), network, device);
        if (id !== version.current) return;
        setPaired(true);
        done(address);
        return;
      }
      if (!page) return;
      const current = first ? await deviceProfiles({ action: "setup", scope: page.scope, name: name.trim() }) : page;
      if (id !== version.current) return;
      creating = false;
      if (first) {
        setPage(current);
        select(current.profiles[0].id);
      }
      if (first && current.profiles[0].name !== name.trim()) {
        setError("Your profile changed. Check the name and connect again.");
        return;
      }
      const address = await connectPrivateInbox(current, first ? current.profiles[0].id : selected, network, device);
      if (id !== version.current) return;
      setPaired(true);
      done(address);
    } catch (reason) {
      if (id !== version.current) return;
      // Recipient retries must verify the saved address against the approved
      // profile in the runtime. Device identity alone is not enough.
      if (recover && !recipient && !creating && !(reason instanceof NetworkConsentRequired)) {
        const saved = await recover().catch(() => undefined);
        if (id !== version.current) return;
        if (saved) {
          done(saved);
          return;
        }
      }
      if (recipient && (reason instanceof NetworkConsentRequired || reason instanceof NetworkSelectionChanged)) {
        setRecipient(undefined);
        setError(reason instanceof NetworkConsentRequired
          ? "Open your Cluster invitation to reconnect this inbox."
          : "Refresh your profile and check that the owner approved this device.");
      } else if (reason instanceof NetworkConsentRequired) setConsent(true);
      else if (reason instanceof NetworkInviteProfileMismatch) {
        setError("This Cluster uses a different profile. Choose the one you joined with, or reconnect your listed agent.");
      } else if (reason instanceof NetworkSelectionChanged) {
        setPage(undefined);
        setError("Your profile or device access changed. Refresh to check who you’re connecting as.");
      } else {
        if (creating) setPage(undefined);
        setError(enrollmentError(reason, false));
      }
    } finally {
      if (id === version.current) setBusy(false);
    }
  }

  async function refresh() {
    const id = version.current;
    setBusy(true);
    try {
      if (refreshCluster && !await refreshCluster()) throw new Error();
      if (id === version.current) reload(n => n + 1);
    } catch {
      if (id === version.current) setError("Guard couldn’t refresh this Cluster. Try again.");
    } finally {
      if (id === version.current) setBusy(false);
    }
  }

  if (listed) return children;
  if (paired) return <div className="flex flex-wrap gap-3">
    <ActionButton disabled={inactive} onClick={() => done()}>{continueLabel ?? "Continue to messaging"}</ActionButton>
    <ActionButton disabled={inactive} variant="quiet" onClick={() => setPaired(false)}>Reconnect this device</ActionButton>
  </div>;
  return <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 text-sm">
    <h3 ref={heading} tabIndex={-1} className="font-semibold text-brand-dark">{skip ? "Receive your invite here" : "Private messaging"}</h3>
    <p>{skip ? "Connect this device to get the owner’s invite and exchange encrypted notes after you join."
      : "Send and receive encrypted messages on this device. Your profile stays out of the public directory."}</p>
    {consent && <ConnectGuardCloudButton networkEnrollment label="Continue with Guard Cloud" onConnected={() => setConsent(false)} />}
    {!consent && !page && !recipient && !error && <p role="status">Checking your profile…</p>}
    {recipient && !inactive && <div className="space-y-3">
      <label className="block">Profile name on the invitation
        <input className="mt-1 block w-full rounded-lg border p-2" maxLength={80} value={name}
          disabled={busy || requesting} onChange={event => rename(event.target.value)} /></label>
      {problem && <p role="alert">{problem}</p>}
      {requesting ? <ProfileDevices scope={recipient.scope} inboxOnly
        profile={{ id: recipient.recipient_profile_id, name: name.trim(), thisDevice: false }}
        refresh={() => requestApproval(false)} /> :
        <ActionButton disabled={busy || !name.trim() || !!problem} onClick={() => requestApproval(true)}>Request approval</ActionButton>}
      <ActionButton disabled={busy || !name.trim() || !!problem} onClick={() => void connect()}>
        {busy ? "Connecting…" : "Connect approved device"}
      </ActionButton>
    </div>}
    {!consent && needsApproval && (network ? <p>Open Profiles in the Agents tab and request approval from a device you’ve already connected.</p> : children)}
    {!consent && page && !needsApproval &&
      <form className="space-y-3" onSubmit={event => { event.preventDefault(); void connect(); }}>
        {first && <label className="block">Your name in Clusters
          <input className="mt-1 block w-full rounded-lg border p-2" autoComplete="name" required maxLength={80}
            aria-invalid={!!problem} aria-describedby={problem ? problemId : undefined}
            disabled={busy} value={name} onChange={event => rename(event.target.value)} /></label>}
        {first && problem && <p role="alert" id={problemId}>{problem}</p>}
        {approved.length === 1 && <p>Connect as <strong>{approved[0].name}</strong></p>}
        {approved.length > 1 && <label>Profile <select disabled={busy} value={selected} onChange={event => select(event.target.value)}>
          {approved.map(p => <option key={p.id} value={p.id}>{label(p)}</option>)}
        </select></label>}
        <ActionButton type="submit" disabled={inactive || busy || (first ? !name.trim() || !!problem : !selected)}>
          {busy ? "Connecting…" : "Connect this device"}
        </ActionButton>
      </form>}
    {error && <p role="alert">{error}</p>}
    {!consent && ((!page && !recipient && error) || needsApproval) &&
      <ActionButton variant="quiet" disabled={inactive || busy || profilePending} onClick={refresh}>Refresh profile</ActionButton>}
    {skip && <ActionButton variant="quiet" disabled={inactive || busy || profilePending} onClick={skip}>Join without messaging</ActionButton>}
    {!consent && !invitation.current && network && <ActionButton variant="quiet" disabled={inactive || busy} onClick={() => showListed(true)}>
      Reconnect a listed agent
    </ActionButton>}
  </section>;
}
