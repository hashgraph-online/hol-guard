import { useEffect, useMemo, useRef, useState } from "react";
import {
  HiMiniCheckCircle,
  HiMiniClipboardDocument,
  HiMiniCommandLine,
  HiMiniExclamationTriangle,
  HiMiniLockClosed,
} from "react-icons/hi2";
import {
  importVaultEnvEntries,
  registerVaultReference,
  VaultApiError,
} from "./api";
import {
  buildNativeReference,
  hasControlChars,
  isValidVaultSegment,
  MAX_SECRET_VALUE_BYTES,
  utf8ByteLength,
} from "./env-parser";
import {
  backendDisplayName,
  type VaultBackendId,
  type VaultReferenceRecord,
  type VaultVerifyState,
} from "./types";
import { VaultDialogShell } from "./vault-dialog-shell";

type ManualReferenceDialogProps = {
  open: boolean;
  backend: VaultBackendId;
  existingReferences: ReadonlyArray<VaultReferenceRecord>;
  onClose: () => void;
  onRegistered: (references: VaultReferenceRecord[]) => void;
};

type Mode = "direct" | "terminal";

export function ManualReferenceDialog({
  open,
  backend,
  existingReferences,
  onClose,
  onRegistered,
}: ManualReferenceDialogProps) {
  const [mode, setMode] = useState<Mode>("direct");
  const [scope, setScope] = useState("default");
  const [name, setName] = useState("");
  const [field, setField] = useState("value");
  const [overwriteForRef, setOverwriteForRef] = useState<string | null>(null);
  const [hasValue, setHasValue] = useState(false);
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const [saved, setSaved] = useState(false);
  const [savedState, setSavedState] = useState<VaultVerifyState | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  const valueInputRef = useRef<HTMLInputElement | null>(null);
  const doneButtonRef = useRef<HTMLButtonElement | null>(null);
  const storeName = backendDisplayName(backend);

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
  const overwrite = overwriteForRef === reference;
  const existsAlready = useMemo(
    () => existingReferences.some((item) => item.reference === reference),
    [existingReferences, reference],
  );
  const command = `hol-guard secrets set '${reference}' --value-stdin --json`;

  const clearValueInput = () => {
    if (valueInputRef.current) valueInputRef.current.value = "";
    setHasValue(false);
  };

  useEffect(() => {
    if (!open) {
      clearValueInput();
      return;
    }
    setMode("direct");
    setName("");
    setScope("default");
    setField("value");
    setOverwriteForRef(null);
    setHasValue(false);
    setCopied(false);
    setCopyError(false);
    setSaved(false);
    setSavedState(null);
    setSaving(false);
    setSaveError(null);
    return () => {
      clearValueInput();
    };
  }, [open]);

  useEffect(() => {
    setCopied(false);
    setCopyError(false);
  }, [command]);

  const handleClose = () => {
    if (saving) return;
    clearValueInput();
    onClose();
  };

  const handleDirectSeal = async () => {
    if (!validDraft || saving) return;
    const rawValue = valueInputRef.current?.value ?? "";
    if (!rawValue) {
      setSaveError("Enter or paste the secret value to seal.");
      return;
    }
    if (hasControlChars(rawValue)) {
      setSaveError(
        "Multiline values and control characters are not supported by the native keychain format. Base64-encode multiline keys first.",
      );
      return;
    }
    if (utf8ByteLength(rawValue) > MAX_SECRET_VALUE_BYTES) {
      setSaveError(
        `This value exceeds the ${Math.round(MAX_SECRET_VALUE_BYTES / 1024)} KB per-secret limit.`,
      );
      return;
    }
    if (existsAlready && !overwrite) {
      setSaveError(
        "This reference already exists in Vault. Check Overwrite existing secret to replace it.",
      );
      return;
    }

    setSaving(true);
    setSaveError(null);
    try {
      const answer = await importVaultEnvEntries({
        scope: draft.scope,
        overwrite,
        entries: [{ name: draft.name, field: draft.field, value: rawValue }],
      });
      clearValueInput();
      if (answer.failed_count > 0) {
        const code = answer.results[0]?.error_code;
        setSaveError(
          `Guard could not seal this secret${code ? ` (${code})` : ""}. Check keychain access and try again.`,
        );
        return;
      }
      if (
        answer.imported_count === 0 &&
        answer.overwritten_count === 0 &&
        answer.skipped_count > 0
      ) {
        if (answer.references.length > 0) {
          onRegistered(answer.references);
        }
        setSaveError(
          "This secret already exists in your OS keychain. Check Overwrite existing secret to replace it.",
        );
        return;
      }
      onRegistered(answer.references);
      setSavedState("available");
      setSaved(true);
    } catch (error) {
      setSaveError(
        error instanceof VaultApiError
          ? error.message
          : "Guard could not seal this secret into your OS keychain.",
      );
    } finally {
      setSaving(false);
    }
  };

  const handleTerminalRegister = async () => {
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
      setSavedState(response.state ?? null);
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

  const confirmedAvailable = savedState === "available";
  let savedTitle = `Secret sealed in ${storeName}`;
  let savedDetail = "The value stays encrypted in your OS keychain and is never shown back here.";
  if (savedState === "missing") {
    savedTitle = "Reference registered — value not found in keychain yet";
    savedDetail = "Run the terminal command, then click Verify on the Vault list to confirm it is stored.";
  } else if (!confirmedAvailable) {
    savedTitle = `Reference registered — could not verify ${storeName}`;
    savedDetail = "Guard could not confirm the value in your OS keychain yet. Check keychain access and click Verify on the Vault list before discarding your original copy.";
  }
  let submitLabel = "Register & verify";
  if (saving) submitLabel = mode === "direct" ? "Sealing…" : "Registering…";
  else if (mode === "direct") submitLabel = `Seal in ${storeName}`;

  const switchMode = (next: Mode) => {
    if (next === "terminal") clearValueInput();
    setMode(next);
    setSaveError(null);
  };

  return (
    <VaultDialogShell
      open={open}
      busy={saving}
      titleId="vault-dialog-title"
      title="Add a single secret"
      subtitle={`Seal one key directly into ${storeName} over loopback, or save it from your terminal with hidden stdin.`}
      closeLabel="Close dialog"
      initialFocusRef={saved ? doneButtonRef : undefined}
      initialFocusKey={saved}
      onClose={handleClose}
      headerFooter={
        !saved ? (
          <div
            className="mt-4 inline-flex rounded-lg border border-brand-dark/15 bg-surface-1 p-1 text-xs font-semibold"
            role="tablist"
            aria-label="Secret entry method"
          >
            {([
              { id: "direct" as const, label: "Enter in dashboard" },
              { id: "terminal" as const, label: "Save via terminal" },
            ]).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={mode === tab.id}
                onClick={() => switchMode(tab.id)}
                className={`min-h-9 rounded-md px-3 transition-colors ${
                  mode === tab.id
                    ? "bg-white text-brand-dark shadow-sm"
                    : "text-brand-dark/65 hover:text-brand-dark"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        ) : null
      }
    >
      {saved ? (
        <div className="space-y-4 px-5 py-7 sm:px-7">
          <div
            className={`flex items-start gap-3 rounded-xl border p-4 ${
              confirmedAvailable
                ? "border-emerald-200 bg-emerald-50"
                : "border-amber-200 bg-amber-50"
            }`}
            role="status"
          >
            {confirmedAvailable ? (
              <HiMiniCheckCircle
                className="mt-0.5 h-6 w-6 shrink-0 text-emerald-700"
                aria-hidden="true"
              />
            ) : (
              <HiMiniExclamationTriangle
                className="mt-0.5 h-6 w-6 shrink-0 text-amber-700"
                aria-hidden="true"
              />
            )}
            <div>
              <p
                className={`font-semibold ${
                  confirmedAvailable ? "text-emerald-950" : "text-amber-950"
                }`}
              >
                {savedTitle}
              </p>
              <p
                className={`mt-1 text-sm leading-6 ${
                  confirmedAvailable ? "text-emerald-900" : "text-amber-900"
                }`}
              >
                Handle: <code className="font-mono">{reference}</code>.{" "}
                {savedDetail}
              </p>
            </div>
          </div>
          <div className="flex justify-end">
            <button
              ref={doneButtonRef}
              type="button"
              onClick={handleClose}
              className="min-h-11 rounded-lg bg-brand-dark px-5 py-2.5 text-sm font-semibold text-white hover:bg-brand-blue"
            >
              Done
            </button>
          </div>
        </div>
      ) : (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            if (mode === "direct") void handleDirectSeal();
            else void handleTerminalRegister();
          }}
          className="space-y-5 px-5 py-6 sm:px-7"
        >
          <div className="grid gap-4 sm:grid-cols-3">
            {[
              { label: "Secret name", val: name, set: setName, ph: "OPENAI_API_KEY", auto: true },
              { label: "Scope (project)", val: scope, set: setScope, ph: "default", auto: false },
              { label: "Field", val: field, set: setField, ph: "value", auto: false },
            ].map((item) => (
              <label key={item.label} className="text-sm font-semibold text-brand-dark">
                {item.label}
                <input
                  autoFocus={item.auto}
                  value={item.val}
                  disabled={saving}
                  onChange={(event) => item.set(event.target.value)}
                  placeholder={item.ph}
                  className="mt-1.5 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 font-mono text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                />
              </label>
            ))}
          </div>

          {draft.name && !validDraft ? (
            <p className="-mt-2 text-xs leading-5 text-red-700" role="alert">
              Use letters, numbers, periods, underscores, or hyphens. Each
              segment must be 63 bytes or fewer. Name and field cannot be
              “latest”.
            </p>
          ) : null}

          {mode === "direct" ? (
            <div className="space-y-3">
              <label className="block text-sm font-semibold text-brand-dark">
                Secret value (write-only, never shown)
                <input
                  ref={valueInputRef}
                  type="password"
                  autoComplete="new-password"
                  spellCheck={false}
                  disabled={saving}
                  onChange={(event) => setHasValue(event.target.value.length > 0)}
                  placeholder="Paste or type the secret value"
                  className="mt-1.5 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                />
              </label>
              {validDraft ? (
                <p className="truncate font-mono text-xs text-brand-dark/65">
                  Handle: {reference}
                </p>
              ) : null}
              {existsAlready ? (
                <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs leading-5 text-amber-950">
                  <input
                    type="checkbox"
                    checked={overwrite}
                    disabled={saving}
                    onChange={(event) =>
                      setOverwriteForRef(
                        event.target.checked ? reference : null,
                      )
                    }
                    className="mt-0.5 h-4 w-4 rounded border-amber-400 text-brand-blue focus:ring-brand-blue"
                  />
                  <span>
                    <strong className="font-semibold">
                      Overwrite existing secret
                    </strong>{" "}
                    — this reference already exists in {storeName}.
                  </span>
                </label>
              ) : null}
            </div>
          ) : (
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
                    secret touches this browser tab.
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
          )}

          {saveError ? (
            <p
              className="rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs leading-5 text-red-800"
              role="alert"
            >
              {saveError}
            </p>
          ) : null}

          <div className="flex flex-col-reverse gap-3 border-t border-brand-dark/10 pt-5 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-xs text-brand-dark/65">
              {mode === "direct"
                ? "Sent only over 127.0.0.1, sealed with AES-256-GCM, and cleared immediately."
                : "Run the command in your terminal, then register & verify it here."}
            </p>
            <div className="flex shrink-0 justify-end gap-3">
              <button
                type="button"
                disabled={saving}
                onClick={handleClose}
                className="min-h-11 whitespace-nowrap rounded-lg px-4 py-2.5 text-sm font-semibold text-brand-dark/70 hover:bg-surface-1 disabled:opacity-40"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={
                  !validDraft ||
                  saving ||
                  (mode === "direct" &&
                    (!hasValue || (existsAlready && !overwrite)))
                }
                className="inline-flex min-h-11 shrink-0 items-center gap-2 whitespace-nowrap rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-45"
              >
                <HiMiniLockClosed className="h-4 w-4 shrink-0" aria-hidden="true" />
                {submitLabel}
              </button>
            </div>
          </div>
        </form>
      )}
    </VaultDialogShell>
  );
}
