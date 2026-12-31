import { RowSummary } from "./network-page";
import { useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { CopyValue, TransferInput } from "./network-transfer";
import { useNetworkDraft } from "./use-network-draft";
import {
  applyAgentNetworkMembershipUpdate, listAgentNetworkMembershipUpdates,
  refreshAgentNetworkKeys, type AgentNetworkMembershipUpdate,
} from "./guard-api";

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
    <details className="group/row border-b border-brand-dark/10 text-sm text-brand-dark [&[open]]:pb-5">
      <RowSummary title="Apply a membership update" detail="Use the update file the owner sent you." />
      <p className="mb-3 text-slate-600">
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
