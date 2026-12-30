import { useCallback, useEffect, useId, useRef, useState } from "react";
import { CopyValue, TransferInput, useCopyValue } from "./network-transfer";
import { NetworkProfiles } from "./network-profiles";
import { PrivateInbox } from "./network-private-inbox";
import { InviteCheck, OwnerCheck, OwnerCode, RequestCheck } from "./network-request-check";
import { joinAgentNetwork, maxInviteLength, NetworkInviteProfileMismatch, NetworkInviteRejected, readInvite } from "./network-enrollment-api";
import type { GuardCloudUserProfile } from "./guard-types";
import { useNetworkDraft } from "./use-network-draft";
import { ActionButton } from "./approval-center-primitives";
import {
  applyAgentNetworkMembershipUpdate,
  connectAgentNetworkRelay,
  createAgentNetworkJoinRequest,
  listAgentNetworkMembershipUpdates,
  prepareAgentNetworkInvite,
  refreshAgentNetworkKeys,
  type AgentNetworkJoinRequest, type AgentNetworkMembershipUpdate, type AgentNetworkPreparedInvite,
} from "./guard-api";

const fieldClass = "mt-2 w-full rounded-lg border border-brand-dark/25 bg-white px-3 py-2 text-sm text-brand-dark";
const labelClass = "block text-sm font-semibold text-brand-dark";
const maxKeyPackageLength = 32 * 1024;
const maxJoinRequestLength = maxKeyPackageLength + 640;

function validKeyPackage(value: unknown): value is string {
  return typeof value === "string" && value.length <= maxKeyPackageLength &&
    !value.startsWith("hol_pair_") && !/^[a-f0-9]{64}$/i.test(value) && /^[A-Za-z0-9_-]+$/.test(value);
}

export function readNetworkJoinRequest(text: string): AgentNetworkJoinRequest | null {
  if (text.length > maxJoinRequestLength) return null;
  const input = text.trim();
  if (validKeyPackage(input)) return { key_package: input };
  try {
    const value: unknown = JSON.parse(input);
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const fields = value as Record<string, unknown>;
    const { key_package, relay_uaid } = fields;
    if (Object.keys(fields).length !== 2 || !validKeyPackage(key_package) ||
      typeof relay_uaid !== "string" || relay_uaid.length > 512 || !/^uaid:[A-Za-z0-9:._-]+(?:;[A-Za-z][A-Za-z0-9_-]*=(?:[A-Za-z0-9:._@~-]|%[0-9A-Fa-f]{2})+)*$/.test(relay_uaid)) return null;
    return { key_package, relay_uaid };
  } catch {
    return null;
  }
}

function NetworkRelayConnect({ onConnected, onPending }: {
  onConnected?: (address: string) => void;
  onPending?: (pending: boolean) => void;
}) {
  const id = useId();
  const [code, setCode] = useState("");
  const [pending, setPending] = useState(false);
  const [result, setResult] = useState<{ text: string; failed: boolean }>();
  const valid = /^hol_pair_[A-Za-z0-9_-]{32}$/.test(code.trim());
  useNetworkDraft(!!code || pending);
  async function connect() {
    if (!valid || pending) return;
    const submitted = code.trim();
    setPending(true);
    onPending?.(true);
    setCode("");
    setResult(undefined);
    try {
      const { relay_uaid } = await connectAgentNetworkRelay(submitted);
      if (relay_uaid) onConnected?.(relay_uaid);
      setResult({
        text: relay_uaid ? "Relay connected." : "Device paired. Share membership updates manually until a relay address is available.",
        failed: false,
      });
    } catch {
      setResult({ text: "Guard couldn’t connect to the relay. Check your connection and get a fresh pairing code, or continue manually.", failed: true });
    } finally {
      setPending(false);
      onPending?.(false);
    }
  }

  return (
    <details className="mt-4 text-sm text-brand-dark">
      <summary className="cursor-pointer font-medium">Set up automatic updates with a pairing code (optional)</summary>
      <p className="mt-2 text-slate-700">A relay delivers encrypted notes, work requests and membership updates. If Guard already connected this device, you don’t need a pairing code.</p>
      <form className="mt-3" onSubmit={(event) => { event.preventDefault(); void connect(); }}>
        <label htmlFor={id} className={labelClass}>One-time relay pairing code</label>
        <input id={id} className={fieldClass} type="password" autoComplete="off" maxLength={128}
          disabled={pending} value={code} onChange={(event) => { setCode(event.target.value); setResult(undefined); }} />
        <div className="mt-3">
          <ActionButton variant="outline" type="submit" disabled={!valid || pending}>
            {pending ? "Connecting…" : "Connect relay"}
          </ActionButton>
        </div>
        {result ? <p className="mt-2" role={result.failed ? "alert" : "status"}>{result.text}</p> : null}
      </form>
    </details>
  );
}

function useExpired(deadline: number) {
  const [, tick] = useState(0);
  const expired = !Number.isFinite(deadline) || deadline <= Date.now();
  useEffect(() => {
    if (expired) return;
    const timer = window.setTimeout(() => tick(value => value + 1), Math.min(deadline - Date.now() + 1, 2147483647));
    return () => window.clearTimeout(timer);
  });
  return expired;
}

export function NetworkJoinPanel({ onJoined, onUnconfirmed, profiles, inactive }: {
  inactive?: boolean;
  onJoined: (networkId: string) => void;
  onUnconfirmed: () => void;
  profiles?: { cloudProfile?: GuardCloudUserProfile | null; canConnect?: boolean };
}) {
  const [request, setRequest] = useState<AgentNetworkJoinRequest | null>(null);
  const [connectedAddress, setConnectedAddress] = useState<string>();
  const [setup, setSetup] = useState<"new" | "update" | null>(null);
  const [connecting, setConnecting] = useState(false);
  const [inviteText, setInviteText] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [pending, setPending] = useState<"request" | "join" | null>(null);
  const [manual, setManual] = useState(false);
  const [received, setReceived] = useState(false);
  const [profilePending, setProfilePending] = useState(false);
  const onInviteSetup = useCallback((saving: boolean) => {
    setProfilePending(saving);
    if (saving) setConfirmed(false);
  }, []);
  const busy = !!pending || profilePending || connecting;
  useNetworkDraft(busy || !!request || !!inviteText);
  const [error, setError] = useState("");
  const invite = inviteText ? readInvite(inviteText) : null;
  const expiresAt = invite ? Date.parse(invite.expires_at) : NaN;
  const expired = useExpired(expiresAt);
  const [hasInvite, setHasInvite] = useState(false);
  const returnToInvite = useRef(false);
  const focusInvite = useCallback((node: HTMLElement | null) => {
    if (!node || !returnToInvite.current) return;
    node.focus();
    if (node instanceof HTMLButtonElement) returnToInvite.current = false;
  }, []);
  const relayAddress = request?.relay_uaid ?? connectedAddress;
  const requestHint = request && relayAddress && !request.relay_uaid
    ? "Your join request changed. Share the updated request privately and compare the new code with the owner."
    : relayAddress ? "Send your request privately to the owner. Keep this page open to receive their invite."
    : "Send this request privately to the owner. You can join without a pairing code. To share notes later, open Shared context → Set up messaging on both devices.";

  const receiveInvite = useCallback((text: string) => {
    setConfirmed(false);
    setError("");
    setReceived(true);
    setInviteText(text);
  }, []);

  async function requestInvite() {
    setManual(false);
    setPending("request");
    setError("");
    try {
      const reply = await createAgentNetworkJoinRequest();
      setRequest({ ...reply, relay_uaid: reply.relay_uaid ?? connectedAddress });
      setSetup(profiles?.canConnect && reply.device_key_id && !reply.relay_uaid && !connectedAddress ? "new" : null);
    } catch {
      setError("Guard could not create a join request. Try again.");
    } finally {
      setPending(null);
    }
  }

  async function join() {
    if (!invite || busy || !confirmed || expired || expiresAt <= Date.now()) return;
    setPending("join");
    setError("");
    try {
      onJoined(await joinAgentNetwork(invite, invite.owner_fingerprint_sha256));
    } catch (reason) {
      setConfirmed(false);
      if (reason instanceof NetworkInviteProfileMismatch) {
        setError("Reconnect the profile you used to request this invite, then try again. Your invite is still unused.");
      } else if (reason instanceof NetworkInviteRejected) {
        setReceived(false);
        setRequest(null);
        setHasInvite(false);
        setInviteText("");
        setError("This invite didn’t work on this device. Each request works once. Create a new request and ask the owner to check the member list before inviting you again.");
      } else onUnconfirmed();
    } finally {
      setPending(null);
    }
  }

  if (setup && request?.device_key_id) return (
    <div className="mt-6 space-y-4">
      <PrivateInbox device={request.device_key_id} signIn={profiles?.cloudProfile === null}
        suggestion={profiles?.cloudProfile?.display_name ?? undefined} inactive={inactive}
        skip={() => setSetup(null)} profilePending={profilePending}
        done={address => {
          if (!address) return;
          if (setup === "update") setConnectedAddress(address);
          else setRequest({ ...request, relay_uaid: address });
          setSetup(null);
        }}>
        <NetworkProfiles cloudProfile={profiles?.cloudProfile} onInviteSetup={onInviteSetup} />
      </PrivateInbox>
    </div>
  );

  return (
    <div className="mt-6 space-y-5">
      {!hasInvite && !received && <section aria-labelledby="network-request-title">
        <h3 id="network-request-title" className={labelClass}>{request ? "Waiting for the owner" : "Request access for this device"}</h3>
        <p role="status" className="my-2 text-sm text-slate-700">{request ? requestHint :
          "Guard creates a request you can send privately to the Cluster owner. Come back here with their invite to join."}</p>
        {request
          ? <CopyValue key={relayAddress} id="network-join-request" label="Join request"
              value={relayAddress ? JSON.stringify({ key_package: request.key_package, relay_uaid: relayAddress }) : request.key_package} />
          : <div className="mt-4 flex flex-wrap gap-2">
            <ActionButton className="bg-blue-700! hover:bg-blue-800!" disabled={busy} onClick={() => void requestInvite()}>
              {pending === "request" ? "Creating request…" : "Create join request"}
            </ActionButton>
            <ActionButton ref={focusInvite} variant="quiet" disabled={busy} onClick={() => {
              returnToInvite.current = true;
              setHasInvite(true);
            }}>I already have an invite</ActionButton>
          </div>}
        {request && !invite && <RequestCheck request={{ key_package: request.key_package, relay_uaid: relayAddress }} />}
        {request?.device_key_id && profiles?.canConnect && !relayAddress && !invite &&
          <ActionButton variant="quiet" disabled={busy} onClick={() => setSetup("update")}>Connect for messaging</ActionButton>}
        {!profiles?.canConnect && !pending && !profilePending && !invite && !relayAddress &&
          <NetworkRelayConnect onConnected={setConnectedAddress} onPending={setConnecting} />}
        {request && relayAddress ? (
          <details className="mt-4 text-sm text-brand-dark">
            <summary className="cursor-pointer font-medium">Share a manual join request</summary>
            <p className="mt-2">This version leaves out messaging and automatic updates.</p>
            <CopyValue id="network-join-request-manual" label="Manual join request" value={request.key_package} />
            {!invite && <RequestCheck request={{ key_package: request.key_package }} />}
          </details>
        ) : null}
      </section>}
      {(request || hasInvite) && <section ref={focusInvite} tabIndex={-1} className="border-t border-brand-dark/15 pt-5" aria-label="Check the owner’s invite">
        {request && relayAddress && !manual && !inviteText && <InviteCheck inactive={inactive}
          keyPackage={request.key_package} address={relayAddress} onReceive={receiveInvite}
          onManual={() => setManual(true)} />}
        {!received && (manual || !request || !relayAddress || !!inviteText) && <TransferInput id="network-invite" label="Invite from the owner" limit={maxInviteLength}
          value={inviteText} disabled={busy}
          onChange={text => { setManual(true); setInviteText(text); setConfirmed(false); setError(""); }} />}
        {inviteText && !invite ? <p className="mt-2 text-sm text-brand-dark/80" role="status">Paste the complete invite from the owner.</p> : null}
        {invite && expired ? <p className="mt-2 text-sm text-brand-dark/80" role="status">This invite has expired. Ask the owner for a fresh one.</p> : null}
        {invite && !expired && <OwnerCheck received={received} name={invite.display_name}
          expiresAt={expiresAt} fingerprint={invite.owner_fingerprint_sha256}
          confirmed={confirmed} disabled={busy} onConfirm={setConfirmed} />}
        <div className="mt-3">
          <ActionButton variant="outline" disabled={!invite || !confirmed || expired || busy} onClick={() => void join()}>
            {pending === "join" ? "Verifying invite…" : "Join verified Cluster"}
          </ActionButton>
          <ActionButton variant="quiet" disabled={busy} onClick={() => {
            setRequest(null); setHasInvite(false); setConfirmed(false); setInviteText(""); setError("");
            setReceived(false);
          }}>Stop and discard</ActionButton>
        </div>
        {invite && profiles && !pending && <div className="mt-4">
          <NetworkProfiles cloudProfile={profiles.cloudProfile} inviteExpired={expired} onInviteSetup={onInviteSetup} />
        </div>}
      </section>}
      {error ? <p className="text-sm text-brand-dark" role="alert">{error}</p> : null}
    </div>
  );
}

export const clusterJoinLink = "hol-guard-desktop://networks/join";
const joinInstructions = `Join my Cluster in HOL Guard. Open this link and choose Create join request:
${clusterJoinLink}

If the link doesn’t open, go to Clusters → Browse Clusters → Join a Cluster → Create join request.
Send me the request privately. Never send me a pairing code. We’ll compare codes on a call before you open my invite on the same device.
If we join without messaging, we can set it up later in Shared context on both devices.`;

export function reviewClusterRequest() {
  document.querySelector<HTMLDetailsElement>("#cluster-requests")?.setAttribute("open", "");
  document.getElementById("network-invite-title")?.focus();
}

export function InviteShortcut() {
  const { copy, status, manual } = useCopyValue(joinInstructions,
    "Join steps copied. Send them privately. You’ll review the request before anyone joins.", "Copy the steps below and send them privately.");
  return <>
    <ActionButton variant="outline" onClick={copy}>Invite someone</ActionButton>
    <ActionButton variant="quiet" onClick={reviewClusterRequest}>Review a request</ActionButton>
    <p className="w-full text-sm empty:sr-only" role="status">{status}</p>
    {manual && <textarea aria-label="Steps to share" className="w-full rounded-lg border p-2 text-sm"
      rows={8} readOnly value={joinInstructions} onFocus={event => event.currentTarget.select()} />}
  </>;
}

export function NetworkInvitePanel({ networkId, name, connectOwner, onPrepared, epoch }: {
  networkId: string; name: string; connectOwner?: () => void; onPrepared: () => void; epoch?: number | null;
}) {
  const [request, setRequest] = useState("");
  const [delivery, setDelivery] = useState<"send" | "manual">();
  const deliveryGroup = useId();
  const [connecting, setConnecting] = useState(false);
  const [verified, setVerified] = useState(false);
  const [prepared, setPrepared] = useState<AgentNetworkPreparedInvite | null>(null);
  const [retryHint, setRetryHint] = useState("");
  const [needsConnection, setNeedsConnection] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const joinRequest = readNetworkJoinRequest(request);
  const locked = pending || connecting || !!error;
  const canApprove = !!joinRequest && verified && (!joinRequest.relay_uaid || !!delivery) && !locked;
  const stale = epoch != null && prepared?.epoch != null && epoch > prepared.epoch;
  const expired = useExpired(Date.parse(prepared?.invite.expires_at ?? "")) || stale;
  useNetworkDraft(prepared ? !prepared.inviteQueued && !expired : !!request);
  let approveLabel = "Approve and create invite";
  if (pending) approveLabel = "Preparing invite…";
  else if (delivery === "send") approveLabel = "Approve and send invite";

  let inviteStatus = "";
  if (prepared) {
    const deadline = new Date(prepared.invite.expires_at).toLocaleString();
    if (stale) {
      inviteStatus = "Cluster access changed. Check the device list before sharing another invite.";
    } else if (expired) {
      inviteStatus = "This invite expired. Check membership before inviting the device again.";
    } else if (prepared.inviteQueued) {
      inviteStatus = "Encrypted invite queued. Ask the member to keep their join request open until the invite arrives. It expires at " + deadline + ".";
    } else {
      inviteStatus = "Send this invite privately to the member before " + deadline + ".";
    }
  }

  async function prepare() {
    if (!joinRequest || !canApprove) return;
    setRetryHint("");
    setNeedsConnection(false);
    setPending(true);
    setError("");
    try {
      const reply = await prepareAgentNetworkInvite(networkId, joinRequest.key_package,
        delivery === "send" ? joinRequest.relay_uaid : undefined);
      if (typeof reply === "string") {
        setDelivery(undefined);
        setVerified(false);
        if (reply === "connect_owner") {
          setNeedsConnection(true);
        } else if (reply === "queue_full") {
          setRetryHint("The delivery queue is full. No member was added. Check the code again to create an invite you can share privately, or retry delivery later.");
        } else {
          setRequest("");
          setRetryHint(reply === "already_member"
            ? "This device already belongs to the Cluster. To add another device, create the request on that device."
            : "Guard couldn’t verify this request. No member was added. Ask the member to copy the full join request and paste it here again.");
        }
        return;
      }
      setPrepared(reply);
      onPrepared();
    } catch {
      setError("Guard couldn’t confirm whether this member was added. Check Recent membership updates before starting a new invite.");
    } finally {
      setPending(false);
    }
  }

  async function recoverInvite() {
    if (!joinRequest || !error || pending || connecting) return;
    setPending(true);
    try {
      const reply = await prepareAgentNetworkInvite(networkId, joinRequest.key_package,
        delivery === "send" ? joinRequest.relay_uaid : undefined, "lookup");
      if (typeof reply === "string") return;
      setError("");
      setPrepared(reply);
      onPrepared();
    } catch {
      setError("Guard couldn’t find an active invite for this request. Check Recent membership updates before starting another invite.");
    } finally {
      setPending(false);
    }
  }

  return (
    <section className="mt-5 border-t border-brand-dark/15 pt-5" aria-labelledby="network-invite-title">
      <h3 id="network-invite-title" tabIndex={-1} className={labelClass}>Invite a member</h3>
      {prepared ? (
        <>
          <p role="status" className="mt-2 text-sm text-slate-700">{inviteStatus}</p>
          {!expired && <details open={!prepared.inviteQueued} className="mt-3 text-sm">
            <summary className="cursor-pointer font-medium">Share the invite manually</summary>
            <CopyValue id="network-signed-invite" label="Signed invite" value={JSON.stringify(prepared.invite)} />
          </details>}
          {!stale && <>
          <p className="mt-4 text-sm text-slate-700">On a trusted call, read this code to the member. Ask them to check every group before joining.</p>
          <OwnerCode fingerprint={prepared.invite.owner_fingerprint_sha256} />
          <p className="mt-4 text-sm text-brand-dark/80">If the Cluster already has members, send them this membership update so they can continue receiving messages.</p>
          <CopyValue id="network-membership-update" label="Membership update" value={JSON.stringify(prepared.membershipUpdate)} />
          {!prepared.relayQueued ? (
            <p className="mt-3 text-sm text-brand-dark" role="status">The relay queue is full. Share this membership update with existing members.</p>
          ) : null}
          {prepared.relayEnabled ? <p className="mt-3 text-sm text-brand-dark" role="status">Future membership updates will be sent to this member through the relay.</p> : null}
          </>}
          <ActionButton variant="quiet" onClick={() => { setPrepared(null); setRequest(""); setDelivery(undefined); setVerified(false); }}>Invite another member</ActionButton>
        </>
      ) : (
        <>
          <p className="mt-3 text-sm text-slate-700">Send these steps privately. They don’t grant access.</p>
          <CopyValue id="network-invite-steps" label="Join instructions" value={joinInstructions} />
          <p className="my-2 text-sm text-slate-700">Only accept a request from someone you’ve verified. Approval adds their device to <bdi className="break-all">{name}</bdi> immediately, even if they never receive the invite. They can read new messages once connected.</p>
          <TransferInput id="network-peer-request" label="Member’s join request" limit={maxJoinRequestLength}
            value={request} disabled={locked} onChange={text => {
              setRequest(text);
              setNeedsConnection(false);
              setRetryHint("");
              setVerified(false);
              setDelivery(undefined);
            }} />
          {request && !joinRequest ? <p className="mt-2 text-sm text-brand-dark/80" role="status">Paste the complete join request.</p> : null}
          {retryHint && <p role="alert" className="mt-3 text-sm">{retryHint}</p>}
          {needsConnection && <div className="mt-3 space-y-2">
            <p role="alert">This device needs a messaging connection. No member was added. {connectOwner
              ? "Connect your device, then return here to check the code again."
              : "Use a messaging-enabled alpha or choose Without messaging to share an invite yourself."}</p>
            {connectOwner && <ActionButton variant="outline" disabled={locked} onClick={() => {
              setVerified(false);
              setDelivery(undefined);
              setNeedsConnection(false);
              connectOwner();
            }}>Set up messaging on this device</ActionButton>}
          </div>}
          {joinRequest && <RequestCheck request={joinRequest} onConfirm={setVerified} verified={verified} disabled={locked} />}
          {joinRequest?.relay_uaid ? (
            <div className="mt-3 rounded-lg bg-surface-2 p-3">
              <details><summary>Member’s relay address</summary>
                <code className="mt-1 block break-all text-xs">{joinRequest.relay_uaid}</code>
              </details>
              <fieldset className="mt-3 min-w-0" disabled={locked}>
                <legend className="font-semibold">How should this member join?</legend>
                <label className="flex items-start gap-2 py-2">
                  <input type="radio" name={deliveryGroup} className="mt-1" checked={delivery === "send"} onChange={() => setDelivery("send")} />
                  <span><strong>With messaging</strong><br />Send the encrypted invite and future membership updates to this device. Each send still needs approval.</span>
                </label>
                <label className="flex items-start gap-2 py-2">
                  <input type="radio" name={deliveryGroup} className="mt-1" checked={delivery === "manual"} onChange={() => setDelivery("manual")} />
                  <span><strong>Without messaging</strong><br />Share the invite and updates yourself. Notes and work requests need a separate connection later.</span>
                </label>
              </fieldset>
              {delivery === "send" && !pending && !error && <NetworkRelayConnect onPending={setConnecting} />}
            </div>
          ) : joinRequest && <p className="mt-3 text-sm text-slate-700">This request adds a member without messaging. Send them the invite privately. Once they join, open Shared context → Set up messaging on both devices to exchange notes.</p>}
          <div className="mt-3">
            <ActionButton variant="outline" disabled={!canApprove} onClick={() => void prepare()}>
              {approveLabel}
            </ActionButton>
          </div>
        </>
      )}
      {error && <div className="mt-3 space-y-2 text-sm text-brand-dark">
        <p role="alert">{error}</p>
        <p>Check this device for a saved invite. This won’t add anyone or send another invite.</p>
        <ActionButton variant="outline" disabled={pending} onClick={() => void recoverInvite()}>
          {pending ? "Checking…" : "Find saved invite"}
        </ActionButton>
      </div>}
    </section>
  );
}

export function NetworkMembershipUpdatePanel({ networkId, epoch, onApplied }: { networkId: string; epoch?: number | null; onApplied?: () => void }) {
  const [text, setText] = useState("");
  const [pending, setPending] = useState(false);
  const [result, setResult] = useState("");
  useNetworkDraft(!!text);
  async function applyUpdate() {
    setPending(true);
    setResult("");
    let submitted = false;
    try {
      const value: Partial<AgentNetworkMembershipUpdate> | null = JSON.parse(text);
      if (!value || value.network_id !== networkId || typeof value.commit !== "string" ||
          typeof value.mls_commit_signature !== "string") {
        setResult("Paste a complete membership update for this Cluster.");
        return;
      }
      const { network_id, commit, mls_commit_signature } = value;
      submitted = true;
      const applied = await applyAgentNetworkMembershipUpdate({ network_id, commit, mls_commit_signature });
      setText("");
      setResult(applied.deduplicated ? "This device already has that update." : "Membership updated.");
      onApplied?.();
    } catch {
      if (!submitted) {
        setResult("Choose the complete update file or paste its full text.");
      } else {
        setResult("Guard couldn’t confirm this update. Ask the owner for the next update in order.");
        onApplied?.();
      }
    } finally {
      setPending(false);
    }
  }

  return (
    <details className="mt-5 border-t border-brand-dark/15 pt-5 text-sm text-brand-dark">
      <summary className="cursor-pointer font-medium">Apply a membership update</summary>
      <p className="my-3 text-slate-700">
        {epoch != null && `Ask the owner for update ${epoch + 1}. `}If you missed several updates, apply them in order.
      </p>
      <TransferInput id="network-update-input" label="Signed update from the owner" limit={176 * 1024}
        value={text} disabled={pending} onChange={value => { setText(value); setResult(""); }} />
      <div className="mt-3">
        <ActionButton variant="outline" disabled={pending || !text.trim()} onClick={() => void applyUpdate()}>
          {pending ? "Applying update…" : "Apply update"}
        </ActionButton>
      </div>
      {result ? <p className="mt-3" role="status">{result}</p> : null}
    </details>
  );
}

export function NetworkMembershipUpdateHistory({ networkId, rekeyEpoch, rekeyRequired, onRekey }: {
  networkId: string;
  rekeyEpoch?: number | null;
  rekeyRequired?: boolean;
  onRekey?: () => void;
}) {
  const [updates, setUpdates] = useState<(AgentNetworkMembershipUpdate & { mls_epoch: number })[] | null>(null);
  const [error, setError] = useState(false);
  const [rekeyPending, setRekeyPending] = useState(false);
  const [rekeyMessage, setRekeyMessage] = useState("");

  async function refresh() {
    setUpdates(null);
    setError(false);
    try {
      const response = await listAgentNetworkMembershipUpdates(networkId);
      setUpdates(response.items);
    } catch {
      setError(true);
    }
  }

  async function rekey(epoch: number) {
    setRekeyPending(true);
    setRekeyMessage("");
    try {
      const result = await refreshAgentNetworkKeys(networkId, epoch);
      setRekeyMessage(result.relay_queued
        ? "The relay queued the update for connected members. Share it from Recent membership updates with other members."
        : "Copy the latest membership update below and share it with each member.");
    } catch {
      setRekeyMessage("Guard could not confirm the key update. Check Recent membership updates before trying again.");
    } finally {
      onRekey?.();
      await refresh();
      setRekeyPending(false);
    }
  }

  return (
    <>
    {typeof rekeyEpoch === "number" && <div className="mt-4 flex flex-wrap items-center gap-3">
      {rekeyRequired && <p className="text-sm text-slate-700">Refresh the Cluster keys to keep sending context.</p>}
      <ActionButton variant="outline" disabled={rekeyPending} onClick={() => void rekey(rekeyEpoch)}>
        {rekeyPending ? "Refreshing keys…" : "Refresh Cluster keys"}
      </ActionButton>
    </div>}
    {rekeyMessage && <p className="mt-3 text-sm text-slate-700" role="status">{rekeyMessage}</p>}
    <details className="mt-4 text-sm text-brand-dark" onToggle={(event) => {
      if (event.currentTarget.open) void refresh();
    }}>
      <summary className="cursor-pointer font-medium">Recent membership updates</summary>
      {error ? <p role="alert" className="mt-3">Guard could not read these updates. Close and reopen this section to retry.</p> : null}
      {!error && updates === null ? <p role="status" className="mt-3">Loading updates…</p> : null}
      {updates?.length === 0 ? <p className="mt-3">No membership updates yet.</p> : null}
      {updates?.map(({ mls_epoch, ...update }) => (
        <CopyValue key={mls_epoch} id={`network-update-${mls_epoch}`}
          label={`Membership update ${mls_epoch}`} value={JSON.stringify(update)} />
      ))}
    </details>
    </>
  );
}
