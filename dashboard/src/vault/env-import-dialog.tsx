import { useEffect, useMemo, useRef, useState } from "react";
import {
  HiMiniExclamationTriangle,
  HiMiniLockClosed,
  HiMiniXMark,
} from "react-icons/hi2";
import { importVaultEnvEntries, VaultApiError } from "./api";
import {
  EnvDoneStep,
  EnvPreviewRow,
  EnvSelectStep,
  formatBytes,
} from "./env-import-steps";
import {
  buildNativeReference,
  buildReferenceTemplate,
  isValidVaultSegment,
  parseDotEnvContent,
} from "./env-parser";
import {
  backendDisplayName,
  type ParsedEnvSummary,
  type VaultBackendId,
  type VaultImportResponse,
  type VaultReferenceRecord,
} from "./types";

type EnvImportDialogProps = {
  open: boolean;
  backend: VaultBackendId;
  existingReferences: ReadonlyArray<VaultReferenceRecord>;
  onClose: () => void;
  onImported: (references: VaultReferenceRecord[]) => void;
};

type Step = "select" | "review" | "done";

export function EnvImportDialog({
  open,
  backend,
  existingReferences,
  onClose,
  onImported,
}: EnvImportDialogProps) {
  const [step, setStep] = useState<Step>("select");
  const [scope, setScope] = useState("default");
  const [overwrite, setOverwrite] = useState(false);
  const [summary, setSummary] = useState<ParsedEnvSummary | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [parseError, setParseError] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number }>({
    done: 0,
    total: 0,
  });
  const [result, setResult] = useState<VaultImportResponse | null>(null);

  // Security boundary: raw secret values live ONLY in this ref, NEVER in React
  // state, DOM attributes, localStorage, or error logs. Wiped on finish/cancel/unmount.
  const valuesRef = useRef<Map<string, string> | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const doneButtonRef = useRef<HTMLButtonElement | null>(null);

  const wipeSecretMemory = () => {
    if (valuesRef.current) {
      valuesRef.current.clear();
      valuesRef.current = null;
    }
  };

  useEffect(() => {
    if (!open) {
      wipeSecretMemory();
      return;
    }
    setStep("select");
    setScope("default");
    setOverwrite(false);
    setSummary(null);
    setSelectedIds(new Set());
    setParseError(null);
    setImportError(null);
    setImporting(false);
    setProgress({ done: 0, total: 0 });
    setResult(null);
    return () => {
      wipeSecretMemory();
    };
  }, [open]);

  const handleClose = () => {
    if (importing) return;
    wipeSecretMemory();
    onClose();
  };

  useEffect(() => {
    if (!open) return;
    const focusables = () =>
      Array.from(
        dialogRef.current?.querySelectorAll<HTMLElement>(
          "button:not([disabled]), input:not([disabled]), summary",
        ) ?? [],
      );
    if (step === "done") {
      doneButtonRef.current?.focus();
    } else {
      focusables()[0]?.focus();
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        handleClose();
        return;
      }
      if (event.key !== "Tab") return;
      const items = focusables();
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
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
  }, [open, step, importing]);

  const normalizedScope = scope.trim() || "default";
  const scopeValid = isValidVaultSegment(normalizedScope);
  const storeName = backendDisplayName(backend);

  const existingSet = useMemo(() => {
    const refs = new Set<string>();
    for (const item of existingReferences) refs.add(item.reference);
    return refs;
  }, [existingReferences]);

  const validRows = useMemo(
    () => (summary?.rows ?? []).filter((row) => row.status === "valid"),
    [summary],
  );

  const selectedRows = useMemo(
    () => validRows.filter((row) => selectedIds.has(row.id)),
    [validRows, selectedIds],
  );

  const existingCollisionCount = useMemo(() => {
    if (!scopeValid) return 0;
    return selectedRows.filter((row) =>
      existingSet.has(buildNativeReference(normalizedScope, row.normalizedName)),
    ).length;
  }, [existingSet, normalizedScope, scopeValid, selectedRows]);

  const handleFile = async (file: File | null | undefined) => {
    if (!file) return;
    setParseError(null);
    setImportError(null);
    wipeSecretMemory();
    try {
      const content = await file.text();
      const parsed = parseDotEnvContent(file.name, content);
      if (parsed.summary.rows.length === 0) {
        setParseError(
          "No KEY=VALUE entries were found in this file. Choose a standard .env file.",
        );
        return;
      }
      valuesRef.current = parsed.values;
      setSummary(parsed.summary);
      setSelectedIds(
        new Set(
          parsed.summary.rows
            .filter((row) => row.status === "valid")
            .map((row) => row.id),
        ),
      );
      setStep("review");
    } catch (error) {
      wipeSecretMemory();
      setParseError(
        error instanceof Error
          ? error.message
          : "Guard could not read this file. Select a UTF-8 .env file and try again.",
      );
    }
  };

  const toggleRow = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleImport = async () => {
    if (!scopeValid || selectedRows.length === 0 || !valuesRef.current) return;
    const entries = selectedRows
      .map((row) => {
        const value = valuesRef.current?.get(row.id);
        return value !== undefined
          ? { name: row.normalizedName, field: "value", value }
          : null;
      })
      .filter((entry): entry is NonNullable<typeof entry> => entry !== null);
    if (entries.length === 0) {
      setImportError(
        "The temporary in-memory values were cleared. Choose the .env file again to import.",
      );
      return;
    }

    setImporting(true);
    setImportError(null);
    setProgress({ done: 0, total: entries.length });
    try {
      const answer = await importVaultEnvEntries({
        scope: normalizedScope,
        overwrite,
        entries,
        onProgress: (done, total) => setProgress({ done, total }),
      });
      wipeSecretMemory();
      setResult(answer);
      onImported(answer.references);
      setStep("done");
    } catch (error) {
      setImportError(
        error instanceof VaultApiError
          ? error.message
          : "Guard could not seal these entries into your OS keychain. Check that the local daemon is running and try again.",
      );
    } finally {
      setImporting(false);
    }
  };

  const templateText = useMemo(() => {
    if (!result) return "";
    const importedEntries = result.results
      .filter(
        (item) => item.status === "imported" || item.status === "overwritten",
      )
      .map((item) => ({ name: item.name, field: item.field }));
    return buildReferenceTemplate(result.scope, importedEntries);
  }, [result]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-brand-dark/60 p-3 backdrop-blur-sm sm:items-center sm:p-6"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) handleClose();
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="vault-env-import-title"
        className="max-h-[min(820px,calc(100vh-24px))] w-full max-w-2xl overflow-y-auto rounded-2xl bg-white shadow-2xl"
      >
        <div className="border-b border-brand-dark/10 px-5 py-5 sm:px-7">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2
                id="vault-env-import-title"
                className="text-2xl font-semibold tracking-tight text-brand-dark"
              >
                Import a .env file into {storeName}
              </h2>
              <p className="mt-1.5 text-sm leading-6 text-brand-dark/75">
                Values are sealed locally over 127.0.0.1 and never shown,
                logged, or saved in your browser.
              </p>
            </div>
            <button
              type="button"
              disabled={importing}
              onClick={handleClose}
              className="min-h-11 min-w-11 rounded-lg p-2.5 text-brand-dark/50 hover:bg-surface-1 hover:text-brand-dark disabled:opacity-40"
              aria-label="Close import dialog"
            >
              <HiMiniXMark className="h-5 w-5" aria-hidden="true" />
            </button>
          </div>
          <ol
            className="mt-5 grid grid-cols-3 gap-2 text-xs font-semibold text-brand-dark/50"
            aria-label="Import steps"
          >
            {[
              ["select", "Choose .env"],
              ["review", "Review keys"],
              ["done", "Clean up"],
            ].map(([id, label], index) => {
              const active = step === id;
              const completed =
                (id === "select" && step !== "select") ||
                (id === "review" && step === "done");
              return (
                <li
                  key={id}
                  className={`border-t-2 pt-2 ${
                    active
                      ? "border-brand-blue text-brand-dark"
                      : completed
                        ? "border-emerald-600 text-emerald-700"
                        : "border-brand-dark/15"
                  }`}
                >
                  <span className="font-mono">0{index + 1}</span>{" "}
                  <span className="ml-1 hidden sm:inline">{label}</span>
                </li>
              );
            })}
          </ol>
        </div>

        {step === "select" ? (
          <EnvSelectStep
            normalizedScope={normalizedScope}
            parseError={parseError}
            onSelectFile={(file) => void handleFile(file)}
          />
        ) : step === "review" && summary ? (
          <div className="space-y-5 px-5 py-6 sm:px-7">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl bg-surface-1 px-4 py-3 text-xs text-brand-dark/75">
              <div className="flex items-center gap-2">
                <HiMiniLockClosed
                  className="h-4 w-4 text-brand-blue"
                  aria-hidden="true"
                />
                <span>
                  <strong className="font-mono text-brand-dark">
                    {summary.fileName}
                  </strong>{" "}
                  ({formatBytes(summary.fileByteLength)}) ·{" "}
                  <strong className="font-mono text-brand-dark">
                    {summary.validCount}
                  </strong>{" "}
                  ready to import
                </span>
              </div>
              <button
                type="button"
                disabled={importing}
                onClick={() => {
                  wipeSecretMemory();
                  setSummary(null);
                  setStep("select");
                }}
                className="min-h-9 rounded-lg px-2.5 text-xs font-semibold text-brand-blue hover:bg-white disabled:opacity-40"
              >
                Pick a different file
              </button>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <label className="text-sm font-semibold text-brand-dark">
                Scope (project label)
                <input
                  value={scope}
                  disabled={importing}
                  onChange={(event) => setScope(event.target.value)}
                  placeholder="my-project"
                  className="mt-1.5 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal text-brand-dark outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                />
                <span className="mt-1 block text-xs font-normal text-brand-dark/65">
                  Groups references as{" "}
                  <code className="font-mono">
                    guard-secret://native/{normalizedScope}/…
                  </code>
                </span>
              </label>

              <div className="flex items-start pt-1 sm:pt-7">
                <label className="flex cursor-pointer items-start gap-2.5 text-xs leading-5 text-brand-dark/80">
                  <input
                    type="checkbox"
                    checked={overwrite}
                    disabled={importing}
                    onChange={(event) => setOverwrite(event.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-brand-dark/30 text-brand-blue focus:ring-brand-blue"
                  />
                  <span>
                    <strong className="block text-sm font-semibold text-brand-dark">
                      Overwrite existing keys
                    </strong>
                    Off by default so keys already in {storeName} are safely
                    skipped unless you opt in.
                  </span>
                </label>
              </div>
            </div>

            {!scopeValid ? (
              <p className="text-xs text-red-700" role="alert">
                Scope must use letters, numbers, periods, underscores, or
                hyphens and be 63 bytes or fewer.
              </p>
            ) : null}

            {existingCollisionCount > 0 ? (
              <div className="rounded-xl border border-brand-attention/30 bg-brand-attention-bg px-4 py-3 text-xs leading-5 text-brand-dark">
                <strong className="font-semibold">
                  {existingCollisionCount} selected key
                  {existingCollisionCount === 1 ? "" : "s"} already exist in{" "}
                  <code className="font-mono">{normalizedScope}</code>.
                </strong>{" "}
                {overwrite
                  ? "Overwrite is on — those keychain entries will be replaced."
                  : "Overwrite is off — those entries will be skipped safely."}
              </div>
            ) : null}

            <div>
              <div className="flex flex-wrap items-center justify-between gap-2 pb-2">
                <p className="text-xs font-semibold text-brand-dark/75">
                  {selectedRows.length} of {validRows.length} valid key
                  {validRows.length === 1 ? "" : "s"} selected · values hidden
                </p>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={importing || validRows.length === 0}
                    onClick={() =>
                      setSelectedIds(new Set(validRows.map((row) => row.id)))
                    }
                    className="min-h-9 rounded-lg px-2.5 text-xs font-semibold text-brand-blue hover:bg-surface-1 disabled:opacity-40"
                  >
                    Select all
                  </button>
                  <button
                    type="button"
                    disabled={importing || selectedIds.size === 0}
                    onClick={() => setSelectedIds(new Set())}
                    className="min-h-9 rounded-lg px-2.5 text-xs font-semibold text-brand-dark/65 hover:bg-surface-1 disabled:opacity-40"
                  >
                    Clear selection
                  </button>
                </div>
              </div>

              <div className="max-h-72 divide-y divide-brand-dark/10 overflow-y-auto rounded-xl border border-brand-dark/10">
                {summary.rows.map((row) => (
                  <EnvPreviewRow
                    key={row.id}
                    row={row}
                    scope={normalizedScope}
                    scopeValid={scopeValid}
                    checked={selectedIds.has(row.id)}
                    existsInVault={
                      scopeValid &&
                      row.status === "valid" &&
                      existingSet.has(
                        buildNativeReference(
                          normalizedScope,
                          row.normalizedName,
                        ),
                      )
                    }
                    overwrite={overwrite}
                    disabled={importing}
                    onToggle={() => toggleRow(row.id)}
                  />
                ))}
              </div>
            </div>

            {importing ? (
              <div
                role="status"
                aria-live="polite"
                className="space-y-2 rounded-xl bg-surface-1 p-4"
              >
                <div className="flex items-center justify-between text-xs font-semibold text-brand-dark">
                  <span>Sealing into {storeName}…</span>
                  <span className="font-mono tabular-nums">
                    {progress.done}/{progress.total}
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-brand-dark/10">
                  <div
                    className="h-full origin-left bg-brand-blue transition-transform duration-200 motion-reduce:transition-none"
                    style={{
                      transform: `scaleX(${progress.total ? Math.max(0.08, progress.done / progress.total) : 0.1})`,
                    }}
                  />
                </div>
              </div>
            ) : null}

            {importError ? (
              <div
                role="alert"
                className="flex items-start gap-3 rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-800"
              >
                <HiMiniExclamationTriangle
                  className="mt-0.5 h-5 w-5 shrink-0 text-red-700"
                  aria-hidden="true"
                />
                <p>{importError}</p>
              </div>
            ) : null}

            <div className="flex flex-col-reverse gap-3 border-t border-brand-dark/10 pt-5 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-xs text-brand-dark/65">
                Values remain hidden and clear immediately when done.
              </p>
              <div className="flex justify-end gap-3">
                <button
                  type="button"
                  disabled={importing}
                  onClick={handleClose}
                  className="min-h-11 rounded-lg px-4 py-2.5 text-sm font-semibold text-brand-dark/70 hover:bg-surface-1 disabled:opacity-40"
                >
                  Cancel &amp; clear memory
                </button>
                <button
                  type="button"
                  disabled={
                    importing || !scopeValid || selectedRows.length === 0
                  }
                  onClick={() => void handleImport()}
                  className="inline-flex min-h-11 items-center gap-2 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-45"
                >
                  <HiMiniLockClosed className="h-4 w-4" aria-hidden="true" />
                  Seal {selectedRows.length} secret
                  {selectedRows.length === 1 ? "" : "s"}
                </button>
              </div>
            </div>
          </div>
        ) : result ? (
          <EnvDoneStep
            result={result}
            templateText={templateText}
            doneButtonRef={doneButtonRef}
            onDone={handleClose}
          />
        ) : null}
      </div>
    </div>
  );
}
