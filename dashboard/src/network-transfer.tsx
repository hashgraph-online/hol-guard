import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";

export function useExpired(deadline: number) {
  const [, tick] = useState(0);
  const expired = !Number.isFinite(deadline) || deadline <= Date.now();
  useEffect(() => {
    if (expired) return;
    const timer = window.setTimeout(() => tick(value => value + 1), Math.min(deadline - Date.now() + 1, 2147483647));
    return () => window.clearTimeout(timer);
  });
  return expired;
}

export function TransferInput({ id, label, limit, value, disabled, onChange }: {
  id: string; label: string; limit: number; value: string; disabled: boolean; onChange: (text: string) => void;
}) {
  const [reading, setReading] = useState(false);
  const [error, setError] = useState("");
  const manual = useRef<HTMLDetailsElement>(null);
  const [fallback, focusManual] = useState(0);
  useLayoutEffect(() => {
    // Focus only after React has re-enabled the fieldset.
    if (fallback) manual.current?.querySelector("textarea")?.focus();
  }, [fallback]);

  function accept(text: string) {
    const oversized = text.length > limit || new Blob([text]).size > limit;
    if (!oversized && /(?:^|[\s"])(?:hol_pair_|agent:[a-f0-9]{32})/.test(text)) {
      onChange("");
      setError("This is a connection code. Keep it private. Ask the sender for “" + label + "” instead.");
      return;
    }
    onChange(oversized ? "" : text);
    setError(oversized ? "This is too large. Ask the sender for the original file." : "");
  }

  async function load(file?: File) {
    const target = manual.current;
    if (!target || reading || disabled) return;
    onChange("");
    setError("");
    if (file && (file.size > limit || !file.size)) {
      setError(`Choose a nonempty file up to ${limit.toLocaleString()} bytes.`);
      return;
    }
    setReading(true);
    try {
      const text = file
        ? new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer())
        : await navigator.clipboard.readText();
      if (!text) throw new Error("No text");
      if (target.isConnected) accept(text);
    } catch {
      if (!target.isConnected) return;
      target.open = true;
      setError(file ? "Couldn’t read that file. Paste the text below." : "Couldn’t read the clipboard. Paste the text below or choose a file.");
      focusManual(count => count + 1);
    } finally {
      setReading(false);
    }
  }

  return <fieldset disabled={disabled || reading} className="min-w-0">
    <legend className="text-sm font-semibold text-brand-dark">{label}</legend>
    <div className="mt-2 flex flex-wrap items-center gap-2">
      <ActionButton variant="outline" onClick={() => void load()}>Paste from clipboard</ActionButton>
      <label className="cursor-pointer rounded-lg px-3 py-2 text-sm font-semibold text-blue-800 focus-within:ring-2">
        Choose a file
        <input type="file" className="sr-only"
          onChange={event => {
            const file = event.currentTarget.files?.[0];
            event.currentTarget.value = "";
            if (file) void load(file);
          }} />
      </label>
    </div>
    {error && <p className="mt-2 text-sm text-red-800" role="alert">{error}</p>}
    <details ref={manual} className="mt-3 text-sm text-brand-dark">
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
  </fieldset>;
}

export function useCopyValue(value: string, success: string, fallback: string) {
  const [result, setResult] = useState({ status: "", manual: false });
  const copying = useRef(false);
  async function copy() {
    if (copying.current) return;
    copying.current = true;
    setResult({ status: "Copying…", manual: false });
    try {
      await navigator.clipboard.writeText(value);
      setResult({ status: success, manual: false });
      return true;
    } catch {
      setResult({ status: fallback, manual: true });
      return false;
    } finally {
      copying.current = false;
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
