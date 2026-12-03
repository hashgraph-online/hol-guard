import { useEffect, useMemo, useRef, useState } from "react";
import {
  HiMiniCheckCircle,
  HiMiniClipboardDocument,
  HiMiniCommandLine,
  HiMiniInformationCircle,
  HiMiniXMark,
} from "react-icons/hi2";
import { registerVaultReference, VaultApiError } from "./api";
import { buildNativeReference, isValidVaultSegment } from "./env-parser";
import type { VaultReferenceRecord } from "./types";

type ManualReferenceDialogProps = {
  open: boolean;
  onClose: () => void;
  onRegistered: (references: VaultReferenceRecord[]) => void;
};

export function ManualReferenceDialog({
  open,
  onClose,
  onRegistered,
}: ManualReferenceDialogProps) {
  const [scope, setScope] = useState("default");
  const [name, setName] = useState("");
  const [field, setField] = useState("value");
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const [saved, setSaved] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const doneButtonRef = useRef<HTMLButtonElement | null>(null);

  const draft = useMemo(
    () => ({
      scope: scope.trim() || "default",
      name: name.trim(),
      field: field.trim() || "value",
    }),
    [scope, name, field],
  );
  const validDraft =
    isValidVaultSegment(draft.scope) &&
    isValidVaultSegment(draft.name, false) &&
    isValidVaultSegment(draft.field, false);
  const reference = buildNativeReference(draft.scope, draft.name, draft.field);
  const command = `hol-guard secrets set '${reference}' --value-stdin --json`;

  useEffect(() => {
    if (!open) return;
    setName("");
    setScope("default");
    setField("value");
    setCopied(false);
    setCopyError(false);
    setSaved(false);
    setSaving(false);
    setSaveError(null);
  }, [open]);

  useEffect(() => {
    setCopied(false);
    setCopyError(false);
  }, [command]);

  useEffect(() => {
    if (!open) return;
    if (saved) {
      doneButtonRef.current?.focus();
    } else {
      dialogRef.current
        ?.querySelector<HTMLElement>("input[autofocus], input:not([disabled])")
        ?.focus();
    }
    const focusable = () =>
      Array.from(
        dialogRef.current?.querySelectorAll<HTMLElement>(
          "button:not([disabled]), input:not([disabled])",
        ) ?? [],
      );
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== "Tab") return;
      const elements = focusable();
      if (!elements.length) return;
      const first = elements[0];
      const last = elements[elements.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [open, saved, onClose]);

  const handleConfirm = async () => {
    if (!validDraft || saving) return;
    setSaving(true);
    setSaveError(null);
    try {
      const response = await registerVaultReference({
        scope: draft.scope,
        name: draft.name,
        field: draft.field,
        source: "cli",
      });
      onRegistered(response.references);
      setSaved(true);
    } catch (error) {
      setSaveError(
        error instanceof VaultApiError
          ? error.message
          : "Guard could not register this reference in the local daemon index.",
      );
    } finally {
      setSaving(false);
    }
  };

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-brand-dark/60 p-3 backdrop-blur-sm sm:items-center sm:p-6"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="vault-dialog-title"
        className="max-h-[min(760px,calc(100vh-24px))] w-full max-w-2xl overflow-y-auto rounded-2xl bg-white shadow-2xl"
      >
        <div className="border-b border-brand-dark/10 px-5 py-5 sm:px-7">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2
                id="vault-dialog-title"
                className="text-2xl font-semibold tracking-tight text-brand-dark"
              >
                Add a secret via terminal
              </h2>
              <p className="mt-1.5 text-sm leading-6 text-brand-dark/75">
                Create the label here, then let Guard prompt for the value in
                your terminal with hidden input.
              </p>
            </div>
            <button
              type="button"
              onClick={onClose}
              className="min-h-11 min-w-11 rounded-lg p-2.5 text-brand-dark/50 hover:bg-surface-1 hover:text-brand-dark"
              aria-label="Close dialog"
            >
              <HiMiniXMark className="h-5 w-5" aria-hidden="true" />
            </button>
          </div>
          <ol
            className="mt-5 grid grid-cols-3 gap-2 text-xs font-semibold text-brand-dark/50"
            aria-label="Setup steps"
          >
            {["Name reference", "Save value", "Confirm"].map((step, index) => (
              <li
                key={step}
                className={`border-t-2 pt-2 ${
                  index === 0
                    ? "border-brand-blue text-brand-dark"
                    : saved && index === 2
                      ? "border-emerald-600 text-emerald-700"
                      : "border-brand-dark/15"
                }`}
              >
                <span className="font-mono">0{index + 1}</span>{" "}
                <span className="ml-1 hidden sm:inline">{step}</span>
              </li>
            ))}
          </ol>
        </div>

        {saved ? (
          <div className="space-y-4 px-5 py-7 sm:px-7">
            <div
              className="flex items-start gap-3 rounded-xl border border-emerald-200 bg-emerald-50 p-4"
              role="status"
            >
              <HiMiniCheckCircle
                className="mt-0.5 h-6 w-6 shrink-0 text-emerald-700"
                aria-hidden="true"
              />
              <div>
                <p className="font-semibold text-emerald-950">
                  Reference saved
                </p>
                <p className="mt-1 text-sm leading-6 text-emerald-900">
                  Guard will use <code className="font-mono">{reference}</code>{" "}
                  as the reviewed handle. The value stays in the native store.
                </p>
              </div>
            </div>
            <div className="flex justify-end">
              <button
                ref={doneButtonRef}
                type="button"
                onClick={onClose}
                className="min-h-11 rounded-lg bg-brand-dark px-5 py-2.5 text-sm font-semibold text-white hover:bg-brand-blue"
              >
                Done
              </button>
            </div>
          </div>
        ) : (
          <div className="space-y-6 px-5 py-6 sm:px-7">
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="text-sm font-semibold text-brand-dark">
                Reference name
                <input
                  autoFocus
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  placeholder="github-token"
                  className="mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                />
              </label>
              <label className="text-sm font-semibold text-brand-dark">
                Scope
                <input
                  value={scope}
                  onChange={(event) => setScope(event.target.value)}
                  placeholder="my-project"
                  className="mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                />
              </label>
            </div>
            <label className="block text-sm font-semibold text-brand-dark">
              Field
              <input
                value={field}
                onChange={(event) => setField(event.target.value)}
                placeholder="value"
                className="mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
              />
            </label>
            {draft.name && !validDraft ? (
              <p className="-mt-3 text-xs leading-5 text-red-700" role="alert">
                Use letters, numbers, periods, underscores, or hyphens. Each
                segment must be 63 bytes or fewer. Name and field cannot be
                “latest”.
              </p>
            ) : null}

            <div className="rounded-xl border border-brand-dark/10 bg-surface-1 p-4 sm:p-5">
              <div className="flex items-start gap-3">
                <HiMiniCommandLine
                  className="mt-0.5 h-5 w-5 shrink-0 text-brand-blue"
                  aria-hidden="true"
                />
                <div>
                  <p className="text-sm font-semibold text-brand-dark">
                    Run the native setup command
                  </p>
                  <p className="mt-1 text-xs leading-5 text-brand-dark/75">
                    Guard prompts for the value without echoing it. Nothing
                    secret is copied into this page.
                  </p>
                </div>
              </div>
              <code className="mt-4 block overflow-x-auto rounded-lg border border-brand-dark/10 bg-white p-3 font-mono text-[11px] leading-5 text-brand-dark">
                {command}
              </code>
              <div className="mt-3 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  disabled={!validDraft}
                  onClick={async () => {
                    setCopyError(false);
                    try {
                      if (!navigator.clipboard) throw new Error("unavailable");
                      await navigator.clipboard.writeText(command);
                      setCopied(true);
                    } catch {
                      setCopyError(true);
                    }
                  }}
                  className="inline-flex min-h-11 items-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-3 py-2 text-sm font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-50"
                >
                  <HiMiniClipboardDocument
                    className="h-4 w-4"
                    aria-hidden="true"
                  />
                  {copied ? "Copied" : "Copy command"}
                </button>
                {copyError ? (
                  <span className="text-xs text-red-700" role="alert">
                    Copy unavailable. Select the command manually.
                  </span>
                ) : null}
              </div>
            </div>

            {saveError ? (
              <p className="text-sm text-red-700" role="alert">
                {saveError}
              </p>
            ) : null}

            <div className="flex flex-col-reverse gap-3 border-t border-brand-dark/10 pt-5 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-xs text-brand-dark/65">
                <HiMiniInformationCircle
                  className="mr-1 inline h-4 w-4"
                  aria-hidden="true"
                />
                Save the value in your terminal, then confirm here.
              </p>
              <div className="flex justify-end gap-3">
                <button
                  type="button"
                  onClick={onClose}
                  className="min-h-11 rounded-lg px-4 py-2.5 text-sm font-semibold text-brand-dark/70 hover:bg-surface-1"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => void handleConfirm()}
                  disabled={!validDraft || saving}
                  className="min-h-11 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-50"
                >
                  {saving ? "Registering…" : "I saved the value"}
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
