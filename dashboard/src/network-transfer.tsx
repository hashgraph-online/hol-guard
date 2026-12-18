import { useState } from "react";
import { ActionButton } from "./approval-center-primitives";

export function TransferInput({ id, label, limit, value, disabled, onChange }: {
  id: string; label: string; limit: number; value: string; disabled: boolean; onChange: (text: string) => void;
}) {
  const [reading, setReading] = useState(false);
  const [error, setError] = useState("");

  function accept(text: string) {
    const oversized = text.length > limit || new Blob([text]).size > limit;
    onChange(oversized ? "" : text);
    setError(oversized ? "This is too large. Ask the sender for the original file." : "");
  }

  async function load(file: File, input: HTMLInputElement) {
    onChange("");
    setError("");
    if (file.size > limit || !file.size) {
      setError("Choose a nonempty file within the size limit.");
      return;
    }
    setReading(true);
    try {
      const data = await file.arrayBuffer();
      // Discarding the form detaches this input even if its parent stays mounted.
      if (input.isConnected) accept(new TextDecoder("utf-8", { fatal: true }).decode(data));
    } catch {
      setError("Couldn’t read that file. Try pasting the text instead.");
    } finally {
      setReading(false);
    }
  }

  return <fieldset disabled={disabled || reading} className="min-w-0">
    <legend className="text-sm font-semibold text-brand-dark">{label}</legend>
    <label className="mt-2 block text-sm text-slate-700">
      Open a local file (up to {limit.toLocaleString()} bytes)
      <input type="file" className="mt-1 block w-full text-sm file:mr-3 file:rounded-lg file:bg-blue-50 file:px-3 file:py-2 file:font-semibold file:text-blue-800"
        onChange={event => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (file) void load(file, event.currentTarget);
        }} />
    </label>
    <details className="mt-3 text-sm text-brand-dark">
      <summary className="cursor-pointer font-medium">Paste text instead</summary>
      <textarea id={id} aria-label={label} className="mt-2 w-full rounded-lg border p-2 font-mono" rows={3}
        onPaste={event => {
          const text = event.clipboardData.getData("text/plain");
          if (text.length > limit || new Blob([text]).size > limit) {
            event.preventDefault();
            accept(text);
          }
        }}
        autoComplete="off" spellCheck={false} value={value} onChange={event => accept(event.target.value)} />
    </details>
    {reading && <p role="status">Reading on this device…</p>}
    {error && <p role="alert">{error}</p>}
  </fieldset>;
}

export function useCopyValue(value: string, success: string, fallback: string) {
  const [result, setResult] = useState({ status: "", manual: false });
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setResult({ status: success, manual: false });
    } catch {
      setResult({ status: fallback, manual: true });
    }
  }
  return { copy, ...result };
}

export function CopyValue({ id, label, value }: { id: string; label: string; value: string }) {
  const { copy, status } = useCopyValue(value, "Copied.", "Open the text below to copy it manually.");
  function save() {
    const anchor = document.createElement("a");
    anchor.href = URL.createObjectURL(new Blob([value], { type: "text/plain" }));
    anchor.download = id + ".txt";
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(anchor.href), 30000);
  }

  return <div className="mt-3 text-sm text-brand-dark">
    <p className="mb-2 text-slate-700">Keep this private. Delete saved copies after sharing.</p>
    <div className="flex flex-wrap items-center gap-2">
      <ActionButton variant="outline" onClick={copy}>Copy {label.toLowerCase()}</ActionButton>
      <ActionButton variant="quiet" onClick={save}>Save {label.toLowerCase()}</ActionButton>
      <span role="status">{status}</span>
    </div>
    <details className="mt-2">
      <summary className="cursor-pointer">Show {label.toLowerCase()} text</summary>
      <textarea id={id} aria-label={label} className="mt-2 w-full rounded-lg border p-2 font-mono"
        rows={3} value={value} readOnly spellCheck={false} />
    </details>
  </div>;
}
