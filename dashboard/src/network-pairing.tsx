import { useState } from "react";

import { ActionButton } from "./approval-center-primitives";
import {
  createAgentNetworkJoinRequest,
  joinAgentNetwork,
  prepareAgentNetworkInvite,
  type AgentNetworkJoinInvite,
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
  const [request, setRequest] = useState("");
  const [inviteText, setInviteText] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [pending, setPending] = useState<"request" | "join" | null>(null);
  const [error, setError] = useState("");
  const invite = inviteText ? readInvite(inviteText) : null;
  const expiresAt = invite ? Date.parse(invite.expires_at) : NaN;
  const expired = invite !== null && (!Number.isFinite(expiresAt) || expiresAt <= Date.now());

  async function requestInvite() {
    setPending("request");
    setError("");
    try {
      const reply = await createAgentNetworkJoinRequest();
      setRequest(reply.key_package);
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
          ? <CopyValue id="network-join-request" label="Join request" value={request} />
          : <ActionButton variant="outline" disabled={pending !== null} onClick={() => void requestInvite()}>
            {pending === "request" ? "Creating request…" : "Create join request"}
          </ActionButton>}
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
  const [invite, setInvite] = useState<AgentNetworkJoinInvite | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const keyPackage = request.trim();
  const requestValid = /^[A-Za-z0-9_-]+$/.test(keyPackage);

  async function prepare() {
    if (!requestValid) return;
    setPending(true);
    setError("");
    try {
      const reply = await prepareAgentNetworkInvite(networkId, keyPackage);
      setInvite(reply);
    } catch {
      setError("Guard could not prepare this invite. Check the join request and your access to this Network.");
    } finally {
      setPending(false);
    }
  }

  return (
    <section className="mt-5 border-t border-brand-dark/15 pt-5" aria-labelledby="network-invite-title">
      <h3 id="network-invite-title" className={labelClass}>Invite a member</h3>
      {invite ? (
        <>
          <p className="mt-2 text-sm text-brand-dark/80">Send the invite back to the member. It expires in ten minutes.</p>
          <CopyValue id="network-signed-invite" label="Signed invite" value={JSON.stringify(invite)} />
          <p className="mt-4 text-sm text-brand-dark/80">Compare this fingerprint with the member through another trusted channel.</p>
          <CopyValue id="network-owner-fingerprint" label="Owner fingerprint" value={invite.owner_fingerprint_sha256} />
          <ActionButton variant="quiet" onClick={() => { setInvite(null); setRequest(""); }}>Invite another member</ActionButton>
        </>
      ) : (
        <>
          <p className="my-2 text-sm text-brand-dark/80">Paste the join request you received from this member.</p>
          <label htmlFor="network-peer-request" className={labelClass}>Member’s join request</label>
          <textarea id="network-peer-request" className={`${fieldClass} resize-y font-mono`} rows={3}
            maxLength={32 * 1024} value={request} disabled={pending} onChange={(event) => {
              setRequest(event.target.value);
              setError("");
            }} />
          <div className="mt-3">
            <ActionButton variant="outline" disabled={pending || !requestValid} onClick={() => void prepare()}>
              {pending ? "Preparing invite…" : "Prepare signed invite"}
            </ActionButton>
          </div>
        </>
      )}
      {error ? <p className="mt-3 text-sm text-brand-dark" role="alert">{error}</p> : null}
    </section>
  );
}
