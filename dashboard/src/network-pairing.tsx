import { useId, useState } from "react";

import { ActionButton } from "./approval-center-primitives";
import {
  applyAgentNetworkMembershipUpdate,
  connectAgentNetworkRelay,
  createAgentNetworkJoinRequest,
  joinAgentNetwork,
  listAgentNetworkMembershipUpdates,
  prepareAgentNetworkInvite,
  refreshAgentNetworkKeys,
  type AgentNetworkJoinInvite,
  type AgentNetworkJoinRequest,
  type AgentNetworkMembershipUpdate,
  type AgentNetworkPreparedInvite,
} from "./guard-api";

const fieldClass = "mt-2 w-full rounded-lg border border-brand-dark/25 bg-white px-3 py-2 text-sm text-brand-dark";
const labelClass = "block text-sm font-semibold text-brand-dark";
const inviteFields = {
  network_id: 128,
  display_name: 120,
  invite_id: 128,
  expires_at: 64,
  owner_public_key: 64,
  owner_fingerprint_sha256: 64,
  signature: 128,
  mls_welcome: 128 * 1024,
  mls_ratchet_tree: 128 * 1024,
  mls_material_signature: 128,
} satisfies Record<keyof AgentNetworkJoinInvite, number>;
const maxInviteLength = 260 * 1024;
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

function readInvite(input: string): AgentNetworkJoinInvite | null {
  if (input.length > maxInviteLength) return null;
  try {
    const value: unknown = JSON.parse(input);
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const fields = value as Record<string, unknown>;
    if (Object.keys(fields).length !== Object.keys(inviteFields).length) return null;
    for (const [key, limit] of Object.entries(inviteFields)) {
      const field = fields[key];
      if (typeof field !== "string" || field.length === 0 || field.length > limit) return null;
    }
    const invite = value as AgentNetworkJoinInvite;
    if (!/^[a-f0-9]{64}$/.test(invite.owner_fingerprint_sha256)) return null;
    return invite;
  } catch {
    return null;
  }
}

function CopyValue({ id, label, value }: { id: string; label: string; value: string }) {
  const [copyStatus, setCopyStatus] = useState("");
  return (
    <div className="mt-4">
      <label className={labelClass} htmlFor={id}>{label}</label>
      <textarea id={id} className={`${fieldClass} resize-y font-mono`} rows={3} value={value} readOnly />
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <ActionButton variant="quiet" onClick={async () => {
          try {
            await navigator.clipboard.writeText(value);
            setCopyStatus("Copied.");
          } catch {
            setCopyStatus("Select the text to copy it.");
          }
        }}>Copy {label.toLowerCase()}</ActionButton>
        <span className="text-sm text-brand-dark/80" role="status">{copyStatus}</span>
      </div>
    </div>
  );
}

export function NetworkJoinPanel({ onJoined }: { onJoined: (networkId: string) => void }) {
  const [request, setRequest] = useState<AgentNetworkJoinRequest | null>(null);
  const [connectedAddress, setConnectedAddress] = useState<string>();
  const [inviteText, setInviteText] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [pending, setPending] = useState<"request" | "join" | null>(null);
  const [error, setError] = useState("");
  const invite = inviteText ? readInvite(inviteText) : null;
  const expiresAt = invite ? Date.parse(invite.expires_at) : NaN;
  const expired = invite !== null && (!Number.isFinite(expiresAt) || expiresAt <= Date.now());
  const relayAddress = connectedAddress ?? request?.relay_uaid;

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
    if (!invite || !confirmed || expired) return;
    setPending("join");
    setError("");
    try {
      const reply = await joinAgentNetwork(invite, invite.owner_fingerprint_sha256);
      onJoined(reply.network_id);
    } catch {
      setError("Guard could not verify this invite for this device. Ask the owner to check your join request and send a fresh invite.");
    } finally {
      setPending(null);
    }
  }

  return (
    <div className="mt-6 space-y-5">
      <section aria-labelledby="network-request-title">
        <h3 id="network-request-title" className={labelClass}>Request an invite</h3>
        <p className="my-2 text-sm text-brand-dark/80">Send a join request to the Network owner through a channel you trust.</p>
        {request
          ? <CopyValue id="network-join-request" label="Join request"
              value={relayAddress ? JSON.stringify({ key_package: request.key_package, relay_uaid: relayAddress }) : request.key_package} />
          : <ActionButton variant="outline" disabled={pending !== null} onClick={() => void requestInvite()}>
            {pending === "request" ? "Creating request…" : "Create join request"}
          </ActionButton>}
        <NetworkRelayConnect onConnected={setConnectedAddress} />
        {request && relayAddress ? (
          <details className="mt-4 text-sm text-brand-dark">
            <summary className="cursor-pointer font-medium">Share a manual join request</summary>
            <CopyValue id="network-join-request-manual" label="Manual join request" value={request.key_package} />
          </details>
        ) : null}
      </section>
      <section className="border-t border-brand-dark/15 pt-5" aria-labelledby="network-invite-label">
        <label id="network-invite-label" htmlFor="network-invite" className={labelClass}>Paste the invite from the owner</label>
        <textarea id="network-invite" className={`${fieldClass} resize-y font-mono`} rows={3}
          maxLength={maxInviteLength} value={inviteText} disabled={pending !== null}
          onChange={(event) => { setInviteText(event.target.value); setConfirmed(false); setError(""); }} />
        {inviteText && !invite ? <p className="mt-2 text-sm text-brand-dark/80" role="status">Paste the complete invite from the owner.</p> : null}
        {expired ? <p className="mt-2 text-sm text-brand-dark/80" role="status">This invite has expired. Ask the owner for a fresh one.</p> : null}
        {invite && !expired ? (
          <div className="my-3 rounded-lg bg-surface-2 p-3">
            <p className={labelClass}>{invite.display_name}</p>
            <p className="mt-1 text-sm text-brand-dark/80">Compare the full fingerprint with the owner through another trusted channel.</p>
            <code className="mt-2 block break-words text-xs">
              {invite.owner_fingerprint_sha256.match(/.{4}/g)?.join(" ")}
            </code>
            <label className="mt-3 flex items-start gap-2 text-sm text-brand-dark">
              <input type="checkbox" className="mt-1" checked={confirmed} disabled={pending !== null}
                onChange={(event) => setConfirmed(event.target.checked)} />
              The full owner fingerprint matches.
            </label>
          </div>
        ) : null}
        <div className="mt-3">
          <ActionButton variant="outline" disabled={!invite || !confirmed || expired || pending !== null} onClick={() => void join()}>
            {pending === "join" ? "Verifying invite…" : "Join Network"}
          </ActionButton>
        </div>
      </section>
      {error ? <p className="text-sm text-brand-dark" role="alert">{error}</p> : null}
    </div>
  );
}

export function NetworkInvitePanel({ networkId }: { networkId: string }) {
  const [request, setRequest] = useState("");
  const [relayConfirmed, setRelayConfirmed] = useState(false);
  const [prepared, setPrepared] = useState<AgentNetworkPreparedInvite | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const joinRequest = readNetworkJoinRequest(request);

  async function prepare() {
    if (!joinRequest) return;
    setPending(true);
    setError("");
    try {
      const reply = await prepareAgentNetworkInvite(networkId, joinRequest.key_package,
        relayConfirmed ? joinRequest.relay_uaid : undefined);
      setPrepared(reply);
    } catch {
      setError(relayConfirmed
        ? "Guard couldn’t set up relay delivery for this invite. Check your relay connection, or uncheck automatic delivery to prepare a manual invite."
        : "Guard could not prepare this invite. Check the join request and your access to this Network.");
    } finally {
      setPending(false);
    }
  }

  return (
    <section className="mt-5 border-t border-brand-dark/15 pt-5" aria-labelledby="network-invite-title">
      <h3 id="network-invite-title" className={labelClass}>Invite a member</h3>
      {prepared ? (
        <>
          <p className="mt-2 text-sm text-brand-dark/80">Send the invite back to the member. It expires in ten minutes.</p>
          <CopyValue id="network-signed-invite" label="Signed invite" value={JSON.stringify(prepared.invite)} />
          <p className="mt-4 text-sm text-brand-dark/80">Compare this fingerprint with the member through another trusted channel.</p>
          <CopyValue id="network-owner-fingerprint" label="Owner fingerprint" value={prepared.invite.owner_fingerprint_sha256} />
          <p className="mt-4 text-sm text-brand-dark/80">If the Network already has members, send them this membership update so they can continue receiving messages.</p>
          <CopyValue id="network-membership-update" label="Membership update" value={JSON.stringify(prepared.membershipUpdate)} />
          {!prepared.relayQueued ? (
            <p className="mt-3 text-sm text-brand-dark" role="status">The relay queue is full. Share this membership update with existing members.</p>
          ) : null}
          {prepared.relayEnabled ? <p className="mt-3 text-sm text-brand-dark" role="status">Future membership updates will be sent to this member through the relay.</p> : null}
          <ActionButton variant="quiet" onClick={() => { setPrepared(null); setRequest(""); setRelayConfirmed(false); }}>Invite another member</ActionButton>
        </>
      ) : (
        <>
          <p className="my-2 text-sm text-brand-dark/80">Paste the join request you received from this member.</p>
          <label htmlFor="network-peer-request" className={labelClass}>Member’s join request</label>
          <textarea id="network-peer-request" className={`${fieldClass} resize-y font-mono`} rows={3}
            maxLength={maxJoinRequestLength} value={request} disabled={pending} onChange={(event) => {
              setRequest(event.target.value);
              setRelayConfirmed(false);
              setError("");
            }} />
          {request && !joinRequest ? <p className="mt-2 text-sm text-brand-dark/80" role="status">Paste the complete join request.</p> : null}
          {joinRequest?.relay_uaid ? (
            <div className="mt-3 rounded-lg bg-surface-2 p-3">
              <p className={labelClass}>Member’s relay address</p>
              <code className="mt-1 block break-all text-xs">{joinRequest.relay_uaid}</code>
              <label className="mt-3 flex items-start gap-2 text-sm text-brand-dark">
                <input type="checkbox" className="mt-1" checked={relayConfirmed} disabled={pending}
                  onChange={(event) => { setRelayConfirmed(event.target.checked); setError(""); }} />
                I confirmed this address directly with the member. Send their future membership updates automatically.
              </label>
              <NetworkRelayConnect />
            </div>
          ) : null}
          <div className="mt-3">
            <ActionButton variant="outline" disabled={pending || !joinRequest} onClick={() => void prepare()}>
              {pending ? "Preparing invite…" : "Prepare signed invite"}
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
        setResult("Paste a complete membership update for this Network.");
        return;
      }
      const { network_id, commit, mls_commit_signature } = value;
      await applyAgentNetworkMembershipUpdate({ network_id, commit, mls_commit_signature });
      setText("");
      setResult("Membership updated.");
      onApplied?.();
    } catch {
      setResult("Guard could not apply this update. Ask the owner for the next update for this Network.");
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
      {rekeyRequired && <p className="text-sm text-slate-700">Refresh the Network keys to keep sending context.</p>}
      <ActionButton variant="outline" disabled={rekeyPending} onClick={() => void rekey(rekeyEpoch)}>
        {rekeyPending ? "Refreshing keys…" : "Refresh Network keys"}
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
