import { useEffect, useMemo, useRef, useState } from "react";
import { HiMiniXMark } from "react-icons/hi2";
import { importVaultEnvEntries, VaultApiError } from "./api";
import { EnvDoneStep, EnvSelectStep } from "./env-import-steps";
import {
  buildNativeReference,
  buildReferenceTemplate,
  isValidVaultSegment,
  parseDotEnvContent,
} from "./env-parser";
import { EnvReviewStep } from "./env-review-step";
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
  // state, DOM attributes, localStorage, or error logs. `readEpochRef` ensures
  // any in-flight `file.text()` cancelled by close/unmount discards its buffer.
  const valuesRef = useRef<Map<string, string> | null>(null);
  const readEpochRef = useRef(0);
  const openRef = useRef(open);
  openRef.current = open;
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const doneButtonRef = useRef<HTMLButtonElement | null>(null);

  const wipeSecretMemory = () => {
    readEpochRef.current += 1;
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
      ).filter((el) => {
        const closedDetails = el.closest("details:not([open])");
        return !closedDetails || el.tagName === "SUMMARY";
      });
    if (step === "done") {
      doneButtonRef.current?.focus();
    } else {
      (focusables()[0] ?? dialogRef.current)?.focus();
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        handleClose();
        return;
      }
      if (event.key !== "Tab") return;
      const items = focusables();
      if (!items.length) {
        event.preventDefault();
        dialogRef.current?.focus();
        return;
      }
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
    const epoch = readEpochRef.current;
    try {
      const content = await file.text();
      if (!openRef.current || epoch !== readEpochRef.current) {
        return;
      }
      const parsed = parseDotEnvContent(file.name, content);
      if (!openRef.current || epoch !== readEpochRef.current) {
        parsed.values.clear();
        return;
      }
      if (parsed.summary.rows.length === 0) {
        parsed.values.clear();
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
      if (!openRef.current || epoch !== readEpochRef.current) return;
      wipeSecretMemory();
      setParseError(
        error instanceof Error
          ? error.message
          : "Guard could not read this file. Select a UTF-8 .env file and try again.",
      );
    }
  };

  const handleParsedContent = (content: string) => {
    setParseError(null);
    setImportError(null);
    wipeSecretMemory();
    const epoch = readEpochRef.current;
    let parsed: ReturnType<typeof parseDotEnvContent>;
    try {
      parsed = parseDotEnvContent("pasted contents", content);
    } catch (error) {
      setParseError(
        error instanceof Error
          ? error.message
          : "Guard could not parse the pasted text. Copy a standard .env file and try again.",
      );
      return;
    }
    if (!openRef.current || epoch !== readEpochRef.current) {
      parsed.values.clear();
      return;
    }
    if (parsed.summary.rows.length === 0) {
      parsed.values.clear();
      setParseError(
        "No KEY=VALUE entries were found in the pasted text. Copy the full contents of a standard .env file.",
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
      onImported(answer.references);
      if (
        answer.imported_count === 0 &&
        answer.overwritten_count === 0 &&
        answer.failed_count > 0
      ) {
        const codes = Array.from(
          new Set(
            answer.results
              .map((item) => item.error_code)
              .filter((code): code is string => Boolean(code)),
          ),
        );
        const detail = codes.length ? ` (${codes.join(", ")})` : "";
        setImportError(
          `None of the ${answer.failed_count} selected secrets could be sealed${detail}. Fix the issue and retry before modifying your .env file.`,
        );
        return;
      }
      wipeSecretMemory();
      setResult(answer);
      setStep("done");
    } catch (error) {
      if (error instanceof VaultApiError && error.partialResult) {
        onImported(error.partialResult.references);
      }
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
    const mappedEntries = result.results
      .filter(
        (item) =>
          item.status === "imported" ||
          item.status === "overwritten" ||
          item.status === "skipped_existing",
      )
      .map((item) => ({ name: item.name, field: item.field }));
    return buildReferenceTemplate(result.scope, mappedEntries);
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
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby="vault-env-import-title"
        className="max-h-[min(820px,calc(100vh-24px))] w-full max-w-2xl overflow-y-auto rounded-2xl bg-white shadow-2xl outline-none"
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
            onPasteContent={handleParsedContent}
          />
        ) : step === "review" && summary ? (
          <EnvReviewStep
            summary={summary}
            storeName={storeName}
            scope={scope}
            normalizedScope={normalizedScope}
            scopeValid={scopeValid}
            overwrite={overwrite}
            validRows={validRows}
            selectedRows={selectedRows}
            selectedIds={selectedIds}
            existingSet={existingSet}
            existingCollisionCount={existingCollisionCount}
            importing={importing}
            progress={progress}
            importError={importError}
            onChangeScope={setScope}
            onChangeOverwrite={setOverwrite}
            onToggleRow={toggleRow}
            onSelectAll={() =>
              setSelectedIds(new Set(validRows.map((row) => row.id)))
            }
            onClearSelection={() => setSelectedIds(new Set())}
            onPickDifferentFile={() => {
              wipeSecretMemory();
              setSummary(null);
              setStep("select");
            }}
            onCancel={handleClose}
            onImport={() => void handleImport()}
          />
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
