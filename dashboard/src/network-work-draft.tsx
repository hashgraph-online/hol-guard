import { useEffect, useRef, useState } from "react";

export type WorkDraft = {
  mode: "plan" | "run";
  budget: string;
  minutes: number;
  digest: string;
};

export const initialWork: WorkDraft = { mode: "plan", budget: "", minutes: 60, digest: "" };

function validBudget(value: string) {
  return /^[1-9][0-9]*$/.test(value) && Number(value) <= 86400;
}

export function validWork(draft: WorkDraft, epoch?: number | null) {
  return Number.isSafeInteger(epoch) && Number(epoch) >= 0 && /^[a-f0-9]{64}$/.test(draft.digest)
    && validBudget(draft.budget)
    && [15, 60, 240, 1440].includes(draft.minutes);
}

async function sha256(bytes: ArrayBuffer) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

export async function workDocument(draft: WorkDraft, epoch: number, network: string, recipient: string) {
  if (!validWork(draft, epoch)) throw new Error("Check the pack, budget and Network keys.");
  const packageId = crypto.randomUUID().replaceAll("-", "");
  const expiresAt = new Date(Date.now() + draft.minutes * 60_000).toISOString();
  // A correlation digest only. Cancellation still requires authenticated local authority.
  const identity = JSON.stringify(["guard-work-cancel/v1", network, epoch, recipient, packageId]);
  const request = {
    schema_version: "guard-agent-network-work/v1", work_id: packageId,
    mode: draft.mode, capability_pack_digest: draft.digest, budget_units: Number(draft.budget),
    deadline_at: expiresAt, cancellation_digest: await sha256(new TextEncoder().encode(identity).buffer),
  };
  return { packageId, expiresAt, disclosure: "work-request-v1" as const, text: JSON.stringify({ epoch, request }) };
}

export function WorkFields({ draft, onChange }: {
  draft: WorkDraft;
  onChange: (change: Partial<WorkDraft>) => void;
}) {
  const [error, setError] = useState("");
  const sequence = useRef(0);
  useEffect(() => () => { sequence.current++; }, []);
  async function choose(file?: File) {
    const current = ++sequence.current;
    onChange({ digest: "" });
    setError("");
    if (!file) return;
    // Match guard-context-assistance/src/source.rs MAX_FILE_BYTES.
    if (!file.size || file.size > 256 * 1024) {
      setError("Choose a nonempty capability pack up to 256 KiB.");
      return;
    }
    try {
      const digest = await sha256(await file.arrayBuffer());
      if (sequence.current === current) onChange({ digest });
    } catch {
      if (sequence.current === current) setError("Guard could not read the pack. Choose it again.");
    }
  }
  const field = "min-h-11 min-w-0 rounded-lg border border-slate-300 bg-white px-3";
  return <div className="grid min-w-0 gap-3 text-sm sm:col-span-2 sm:grid-cols-2">
    <label className="grid min-w-0 gap-1 sm:col-span-2">Capability pack
      <input type="file" className="min-h-11 min-w-0 max-w-full" onChange={e => void choose(e.target.files?.[0])} />
    </label>
    <div className="min-w-0 sm:col-span-2">
      <p>Choose the pack agreed with your recipient. Only its SHA-256 digest is shared. The recipient must approve the work locally.</p>
      {draft.digest && <code className="break-all text-xs">{draft.digest}</code>}
      {error && <p role="alert">{error}</p>}
    </div>
    <label className="grid min-w-0 gap-1">Runtime limit (seconds)
      <input inputMode="numeric" className={field} maxLength={16} value={draft.budget} aria-invalid={!!draft.budget && !validBudget(draft.budget)}
        onChange={e => onChange({ budget: e.target.value })} />
      {draft.budget && !validBudget(draft.budget) && <span role="alert">Enter a whole number from 1 to 86,400.</span>}
    </label>
    <label className="grid min-w-0 gap-1">Deadline
      <select className={field} value={draft.minutes} onChange={e => onChange({ minutes: Number(e.target.value) })}>
        <option value="15">15 minutes</option><option value="60">1 hour</option>
        <option value="240">4 hours</option><option value="1440">24 hours</option>
      </select>
    </label>
  </div>;
}
