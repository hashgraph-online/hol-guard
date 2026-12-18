import { useCallback, useEffect, useId, useState } from "react";
import { CopyValue, TransferInput, useCopyValue } from "./network-transfer";
import { NetworkProfiles } from "./network-profiles";
import { sha256 } from "./network-digest";
import { joinAgentNetwork, maxInviteLength, NetworkInviteProfileMismatch, NetworkInviteRejected, previewClusterInvite, readInvite } from "./network-enrollment-api";
import type { GuardCloudUserProfile } from "./guard-types";

import { ActionButton } from "./approval-center-primitives";
import {
  applyAgentNetworkMembershipUpdate,
  connectAgentNetworkRelay,
  createAgentNetworkJoinRequest,
  listAgentNetworkMembershipUpdates,
  prepareAgentNetworkInvite,
  refreshAgentNetworkKeys,
  type AgentNetworkJoinRequest,
  type AgentNetworkMembershipUpdate,
  type AgentNetworkPreparedInvite,
} from "./guard-api";

const fieldClass = "mt-2 w-full rounded-lg border border-brand-dark/25 bg-white px-3 py-2 text-sm text-brand-dark";
const labelClass = "block text-sm font-semibold text-brand-dark";
const maxKeyPackageLength = 32 * 1024;
const maxJoinRequestLength = maxKeyPackageLength + 640;

function validKeyPackage(value: unknown): value is string {
  return typeof value === "string" && value.length <= maxKeyPackageLength && /^[A-Za-z0-9_-]+$/.test(value);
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

function RequestCheck({ request, onConfirm, verified, disabled }: {
  request: AgentNetworkJoinRequest;
  onConfirm?: (checked: boolean) => void;
  verified?: boolean;
  disabled?: boolean;
}) {
  const input = JSON.stringify(["guard-cluster-request/v1", request.key_package, request.relay_uaid ?? null]);
  const [result, setResult] = useState<{ input: string; code: string }>();
  useEffect(() => {
    let current = true;
    void sha256(new TextEncoder().encode(input).buffer).then(
      digest => { if (current) setResult({ input, code: digest.match(/.{4}/g)!.join(" ") }); },
      () => { if (current) setResult({ input, code: "" }); },
    );
    return () => { current = false; };
  }, [input]);
  if (result?.input !== input) return <p role="status">Checking this request…</p>;
  if (!result.code) return <p role="alert">Guard couldn’t check this request. Use Guard Desktop to try again.</p>;
  return <div className="my-3 rounded-lg bg-surface-2 p-3 text-sm text-brand-dark">
    <p>Call the {onConfirm ? "member" : "owner"} using a number you already trust. Compare every group below. If any differ, stop.</p>
    <code data-testid="request-code" className="my-2 block text-xs">{result.code}</code>
    {onConfirm && <label className="flex items-start gap-2">
      <input type="checkbox" className="mt-1" checked={verified} disabled={disabled} onChange={event => onConfirm(event.target.checked)} />
      The full request code matches.
    </label>}
  </div>;
}

function NetworkRelayConnect({ onConnected }: { onConnected?: (address: string) => void }) {
  const id = useId();
  const [code, setCode] = useState("");
  const [pending, setPending] = useState(false);
  const [result, setResult] = useState<{ text: string; failed: boolean }>();
  const valid = /^hol_pair_[A-Za-z0-9_-]{32}$/.test(code.trim());

  async function connect() {
    if (!valid || pending) return;
    const submitted = code.trim();
    setPending(true);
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
    }
  }

  return (
    <details className="mt-4 text-sm text-brand-dark">
      <summary className="cursor-pointer font-medium">Connect a relay for automatic membership updates</summary>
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

export function NetworkJoinPanel({ onJoined, onUnconfirmed, profiles }: {
  onJoined: (networkId: string) => void;
  onUnconfirmed: () => void;
  profiles?: { cloudProfile?: GuardCloudUserProfile | null };
}) {
  const [request, setRequest] = useState<AgentNetworkJoinRequest | null>(null);
  const [connectedAddress, setConnectedAddress] = useState<string>();
  const [inviteText, setInviteText] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [pending, setPending] = useState<"request" | "check" | "join" | null>(null);
  const [waiting, setWaiting] = useState(false);
  const [received, setReceived] = useState(false);
  const [profilePending, setProfilePending] = useState(false);
  const onInviteSetup = useCallback((saving: boolean) => {
    setProfilePending(saving);
    if (saving) setConfirmed(false);
  }, []);
  const busy = !!pending || profilePending;
  const [error, setError] = useState("");
  const invite = inviteText ? readInvite(inviteText) : null;
  const expiresAt = invite ? Date.parse(invite.expires_at) : NaN;
  const expired = useExpired(expiresAt);
  const [hasInvite, setHasInvite] = useState(false);
  const relayAddress = connectedAddress ?? request?.relay_uaid;

  async function checkInvite() {
    if (!request || !relayAddress || busy || inviteText) return;
    setPending("check");
    setConfirmed(false);
    setWaiting(false);
    setError("");
    try {
      const result = await previewClusterInvite(request.key_package, relayAddress);
      if (!result.invite) {
        setWaiting(true);
        return;
      }
      const text = JSON.stringify(result.invite);
      if (!readInvite(text)) throw new Error("Invalid invitation");
      setReceived(true);
      setInviteText(text);
    } catch {
      setError("Couldn’t check for an invite. Try again or ask the owner to share it privately.");
    } finally {
      setPending(null);
    }
  }

  async function requestInvite() {
    setPending("request");
    setError("");
    try {
      const reply = await createAgentNetworkJoinRequest();
      setRequest({ key_package: reply.key_package, relay_uaid: reply.relay_uaid });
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

  return (
    <div className="mt-6 space-y-5">
      {!hasInvite && !received && <section aria-labelledby="network-request-title">
        <h3 id="network-request-title" className={labelClass}>{request ? "Waiting for the owner" : "Ask the owner for an invite for this device"}</h3>
        <p className="my-2 text-sm text-slate-700">Send your request privately to the owner. Open their reply here, on this device.</p>
        {request
          ? <CopyValue id="network-join-request" label="Join request"
              value={relayAddress ? JSON.stringify({ key_package: request.key_package, relay_uaid: relayAddress }) : request.key_package} />
          : <ActionButton variant="outline" disabled={pending !== null} onClick={() => void requestInvite()}>
            {pending === "request" ? "Creating request…" : "Create join request"}
          </ActionButton>}
        {request && !invite && <RequestCheck request={{ key_package: request.key_package, relay_uaid: relayAddress }} />}
        {!busy && !invite && !relayAddress && <NetworkRelayConnect onConnected={setConnectedAddress} />}
        {request && relayAddress ? (
          <details className="mt-4 text-sm text-brand-dark">
            <summary className="cursor-pointer font-medium">Share a manual join request</summary>
            <CopyValue id="network-join-request-manual" label="Manual join request" value={request.key_package} />
            {!invite && <RequestCheck request={{ key_package: request.key_package }} />}
          </details>
        ) : null}
        {!request && <ActionButton variant="quiet" disabled={!!pending} onClick={() => setHasInvite(true)}>I already have an invite</ActionButton>}
      </section>}
      {(request || hasInvite) && <section className="border-t border-brand-dark/15 pt-5" aria-label="Check the owner’s invite">
        {request && relayAddress && !inviteText && <div className="mb-4">
          <ActionButton variant="outline" disabled={busy} onClick={() => void checkInvite()}>
            {pending === "check" ? "Checking…" : "Check for invite"}
          </ActionButton>
          {waiting && <p role="status" className="mt-2 text-sm">No invite yet. Check again after the owner approves your request.</p>}
        </div>}
        {received ? <p role="status" className={labelClass}>Invite received. Verify the owner before joining.</p>
          : pending !== "check" && <TransferInput id="network-invite" label="Invite from the owner" limit={maxInviteLength}
          value={inviteText} disabled={busy}
          onChange={text => { setInviteText(text); setConfirmed(false); setWaiting(false); setError(""); }} />}
        {inviteText && !invite ? <p className="mt-2 text-sm text-brand-dark/80" role="status">Paste the complete invite from the owner.</p> : null}
        {invite && expired ? <p className="mt-2 text-sm text-brand-dark/80" role="status">This invite has expired. Ask the owner for a fresh one.</p> : null}
        {invite && profiles && !pending && <div className="mt-4">
          <NetworkProfiles cloudProfile={profiles.cloudProfile} inviteExpired={expired} onInviteSetup={onInviteSetup} />
        </div>}
        {invite && !expired ? (
          <div className="my-3 rounded-lg bg-surface-2 p-3">
            <p className={labelClass}>Unverified Cluster · <bdi className="break-all">{invite.display_name}</bdi></p>
            <p className="text-sm text-slate-700">Expires {new Date(expiresAt).toLocaleString()}</p>
            <p className="mt-2 text-sm text-slate-700">Call the owner using a number you already trust. Compare every group of this fingerprint. If any differ, stop and discard the invite.</p>
            <code className="mt-2 block break-words text-xs">
              {invite.owner_fingerprint_sha256.match(/.{4}/g)?.join(" ")}
            </code>
            <label className="mt-3 flex items-start gap-2 text-sm text-brand-dark">
              <input type="checkbox" className="mt-1" checked={confirmed} disabled={busy}
                onChange={(event) => setConfirmed(event.target.checked)} />
              The full owner fingerprint matches.
            </label>
          </div>
        ) : null}
        <div className="mt-3">
          <ActionButton variant="outline" disabled={!invite || !confirmed || expired || busy} onClick={() => void join()}>
            {pending === "join" ? "Verifying invite…" : "Join verified Cluster"}
          </ActionButton>
          <ActionButton variant="quiet" disabled={busy} onClick={() => {
            setRequest(null); setHasInvite(false); setConfirmed(false); setInviteText(""); setError("");
            setReceived(false); setWaiting(false);
          }}>Stop and discard</ActionButton>
        </div>
      </section>}
      {error ? <p className="text-sm text-brand-dark" role="alert">{error}</p> : null}
    </div>
  );
}

export const clusterJoinLink = "hol-guard-desktop://networks/join";
const joinInstructions = `Join my Cluster in HOL Guard. Open this link and choose Create join request:
${clusterJoinLink}

If the link doesn’t open, go to Clusters → Browse Clusters → Join a Cluster → Create join request.
Send me the request privately, then open my reply on the same device.`;

export function InviteShortcut() {
  const { copy, status, manual } = useCopyValue(joinInstructions,
    "Steps copied. Send them privately. No access granted.", "Copy the steps below and send them privately.");
  return <div className="min-w-0 text-sm">
    <ActionButton variant="outline" onClick={copy}>Invite a member · Copy steps</ActionButton>
    <ActionButton variant="quiet" onClick={() =>
      document.getElementById("network-invite-title")?.focus()}>Review a request</ActionButton>
    <p role="status">{status}</p>
    {manual && <textarea aria-label="Steps to share" className="w-full rounded-lg border p-2"
      rows={8} readOnly value={joinInstructions} onFocus={event => event.currentTarget.select()} />}
  </div>;
}

export function NetworkInvitePanel({ networkId, name }: { networkId: string; name: string }) {
  const [request, setRequest] = useState("");
  const [relayConfirmed, setRelayConfirmed] = useState(false);
  const [verified, setVerified] = useState(false);
  const [prepared, setPrepared] = useState<AgentNetworkPreparedInvite | null>(null);
  const [queueFull, setQueueFull] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const joinRequest = readNetworkJoinRequest(request);
  const expired = useExpired(Date.parse(prepared?.invite.expires_at ?? ""));
  let approveLabel = "Approve and create invite";
  if (pending) approveLabel = "Preparing invite…";
  else if (relayConfirmed) approveLabel = "Approve and send invite";

  let inviteStatus = "";
  if (prepared) {
    const deadline = new Date(prepared.invite.expires_at).toLocaleString();
    if (expired) {
      inviteStatus = "This invite expired. Check membership before inviting the device again.";
    } else if (prepared.inviteQueued) {
      inviteStatus = "Encrypted invite queued. Ask the member to choose Check for invite before " + deadline + ".";
    } else {
      inviteStatus = "Send this invite privately to the member before " + deadline + ".";
    }
  }

  async function prepare() {
    if (!joinRequest || !verified || pending || error) return;
    setQueueFull(false);
    setPending(true);
    setError("");
    try {
      const reply = await prepareAgentNetworkInvite(networkId, joinRequest.key_package,
        relayConfirmed ? joinRequest.relay_uaid : undefined);
      if (reply === "queue_full") {
        setRelayConfirmed(false);
        setQueueFull(true);
        setVerified(false);
        return;
      }
      setPrepared(reply);
    } catch {
      setError("Guard couldn’t confirm whether this member was added. Check Recent membership updates before starting a new invite.");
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
          <p className="mt-4 text-sm text-slate-700">Compare every group with the member over a trusted call.</p>
          <code className="block text-sm">{prepared.invite.owner_fingerprint_sha256.match(/.{4}/g)?.join(" ")}</code>
          <p className="mt-4 text-sm text-brand-dark/80">If the Cluster already has members, send them this membership update so they can continue receiving messages.</p>
          <CopyValue id="network-membership-update" label="Membership update" value={JSON.stringify(prepared.membershipUpdate)} />
          {!prepared.relayQueued ? (
            <p className="mt-3 text-sm text-brand-dark" role="status">The relay queue is full. Share this membership update with existing members.</p>
          ) : null}
          {prepared.relayEnabled ? <p className="mt-3 text-sm text-brand-dark" role="status">Future membership updates will be sent to this member through the relay.</p> : null}
          <ActionButton variant="quiet" onClick={() => { setPrepared(null); setRequest(""); setRelayConfirmed(false); setVerified(false); }}>Invite another member</ActionButton>
        </>
      ) : (
        <>
          <p className="mt-3 text-sm text-slate-700">Send these steps privately. They don’t grant access.</p>
          <CopyValue id="network-invite-steps" label="Join instructions" value={joinInstructions} />
          <p className="my-2 text-sm text-slate-700">Only accept a request from someone you’ve verified. Approval adds their device to <bdi className="break-all">{name}</bdi> immediately, even if they never receive the invite. They can read new messages once connected.</p>
          <TransferInput id="network-peer-request" label="Member’s join request" limit={maxJoinRequestLength}
            value={request} disabled={pending || !!error} onChange={text => {
              setRequest(text);
              setQueueFull(false);
              setVerified(false);
              setRelayConfirmed(false);
            }} />
          {request && !joinRequest ? <p className="mt-2 text-sm text-brand-dark/80" role="status">Paste the complete join request.</p> : null}
          {queueFull && <p role="alert" className="mt-3 text-sm">The delivery queue is full. No member was added. Check the code again to create an invite you can share privately, or retry delivery later.</p>}
          {joinRequest && <RequestCheck request={joinRequest} onConfirm={setVerified} verified={verified} disabled={pending || !!error} />}
          {joinRequest?.relay_uaid ? (
            <div className="mt-3 rounded-lg bg-surface-2 p-3">
              <details><summary>Member’s relay address</summary>
                <code className="mt-1 block break-all text-xs">{joinRequest.relay_uaid}</code>
              </details>
              <label className="mt-3 flex items-start gap-2 text-sm text-brand-dark">
                <input type="checkbox" className="mt-1" checked={relayConfirmed} disabled={pending || !!error}
                  onChange={(event) => { setRelayConfirmed(event.target.checked); }} />
                Send the encrypted invite and future membership updates to this device.
              </label>
              <NetworkRelayConnect />
            </div>
          ) : null}
          <div className="mt-3">
            <ActionButton variant="outline" disabled={pending || !!error || !joinRequest || !verified} onClick={() => void prepare()}>
              {approveLabel}
            </ActionButton>
          </div>
        </>
      )}
      {error ? <p className="mt-3 text-sm text-brand-dark" role="alert">{error}</p> : null}
    </section>
  );
}

export function NetworkMembershipUpdatePanel({ networkId, onApplied }: { networkId: string; onApplied?: () => void }) {
  const [text, setText] = useState("");
  const [pending, setPending] = useState(false);
  const [result, setResult] = useState("");

  async function applyUpdate() {
    setPending(true);
    setResult("");
    try {
      const value: Partial<AgentNetworkMembershipUpdate> | null = JSON.parse(text);
      if (!value || value.network_id !== networkId || typeof value.commit !== "string" ||
          typeof value.mls_commit_signature !== "string") {
        setResult("Paste a complete membership update for this Cluster.");
        return;
      }
      const { network_id, commit, mls_commit_signature } = value;
      await applyAgentNetworkMembershipUpdate({ network_id, commit, mls_commit_signature });
      setText("");
      setResult("Membership updated.");
      onApplied?.();
    } catch {
      setResult("Guard could not apply this update. Ask the owner for the next update for this Cluster.");
    } finally {
      setPending(false);
    }
  }

  return (
    <details className="mt-5 border-t border-brand-dark/15 pt-5 text-sm text-brand-dark">
      <summary className="cursor-pointer font-medium">Apply a membership update</summary>
      <label className={`${labelClass} mt-4`} htmlFor="network-update-input">Signed update from the owner</label>
      <textarea id="network-update-input" className={`${fieldClass} resize-y font-mono`} rows={3}
        maxLength={132 * 1024} value={text} disabled={pending}
        onChange={(event) => { setText(event.target.value); setResult(""); }} />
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
          label={`Membership update for epoch ${mls_epoch}`} value={JSON.stringify(update)} />
      ))}
    </details>
    </>
  );
}
