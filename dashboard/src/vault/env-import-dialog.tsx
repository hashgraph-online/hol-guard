import { useEffect, useMemo, useRef, useState } from "react";
import {
  commitVaultEnvPath,
  importVaultEnvEntries,
  previewVaultEnvPath,
  VaultApiError,
} from "./api";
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
  type VaultBrowseEnvFile,
  type VaultImportResponse,
  type VaultReferenceRecord,
} from "./types";
import { VaultDialogShell } from "./vault-dialog-shell";

type EnvImportDialogProps = {
  open: boolean;
  backend: VaultBackendId;
  existingReferences: ReadonlyArray<VaultReferenceRecord>;
  onClose: () => void;
  onImported: (references: VaultReferenceRecord[]) => void;
};

type Step = "select" | "review" | "done";

type StagedPathSource = {
  filePath: string;
  fileDigest: string;
};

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
  const [stagedPath, setStagedPath] = useState<StagedPathSource | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [previewing, setPreviewing] = useState(false);
  const [conflictCandidates, setConflictCandidates] = useState<
    VaultBrowseEnvFile[]
  >([]);
  const [parseError, setParseError] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number }>({
    done: 0,
    total: 0,
  });
  const [result, setResult] = useState<VaultImportResponse | null>(null);

  // Used only for the drag-and-drop / blind-paste fallback. In the primary
  // daemon-path flow, `valuesRef` stays null and secret values never enter the browser.
  const valuesRef = useRef<Map<string, string> | null>(null);
  const readEpochRef = useRef(0);
  const openRef = useRef(open);
  openRef.current = open;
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
    setStagedPath(null);
    setSelectedIds(new Set());
    setPreviewing(false);
    setConflictCandidates([]);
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

  const handlePreviewPath = async (path: string) => {
    const trimmed = path.trim();
    if (!trimmed) return;
    setParseError(null);
    setImportError(null);
    setConflictCandidates([]);
    wipeSecretMemory();
    setStagedPath(null);
    const epoch = readEpochRef.current;
    setPreviewing(true);
    try {
      const preview = await previewVaultEnvPath(trimmed);
      if (!openRef.current || epoch !== readEpochRef.current) return;
      if (preview.rows.length === 0) {
        setParseError(
          `No KEY=VALUE entries were found in ${preview.file_name}. Choose a standard .env file.`,
        );
        return;
      }
      const rows = preview.rows.map((r) => ({
        id: r.id,
        line: r.line,
        rawKey: r.raw_key,
        normalizedName: r.normalized_name,
        valueByteLength: r.value_byte_length,
        status: r.status,
        reason: r.reason,
      }));
      setSummary({
        fileName: preview.file_path,
        fileByteLength: preview.file_byte_length,
        totalLines: preview.total_lines,
        rows,
        validCount: preview.valid_count,
        duplicateCount: preview.duplicate_count,
        skippedCount: preview.skipped_count,
        errorCount: preview.error_count,
        truncated: false,
      });
      setStagedPath({ filePath: preview.file_path, fileDigest: preview.file_digest });
      if (preview.suggested_scope && isValidVaultSegment(preview.suggested_scope)) {
        setScope(preview.suggested_scope);
      }
      setSelectedIds(new Set(rows.filter((r) => r.status === "valid").map((r) => r.id)));
      setStep("review");
    } catch (error) {
      if (!openRef.current || epoch !== readEpochRef.current) return;
      if (
        error instanceof VaultApiError &&
        error.code === "multiple_env_files" &&
        error.candidates?.length
      ) {
        setConflictCandidates(error.candidates);
      }
      setParseError(
        error instanceof VaultApiError
          ? error.message
          : "Guard could not preview that .env path. Check that your local Guard daemon is running.",
      );
    } finally {
      if (openRef.current && epoch === readEpochRef.current) {
        setPreviewing(false);
      }
    }
  };

  const stageParsedContent = (source: string, content: string): boolean => {
    const epoch = readEpochRef.current;
    let parsed: ReturnType<typeof parseDotEnvContent>;
    try {
      parsed = parseDotEnvContent(source, content);
    } catch (error) {
      setParseError(
        error instanceof Error
          ? error.message
          : "Guard could not parse this .env content. Select a standard .env file.",
      );
      return false;
    }
    if (!openRef.current || epoch !== readEpochRef.current) {
      parsed.values.clear();
      return false;
    }
    if (parsed.summary.rows.length === 0) {
      parsed.values.clear();
      setParseError(
        source === "pasted contents"
          ? "No KEY=VALUE entries were found in the pasted text. Copy the full contents of a standard .env file."
          : "No KEY=VALUE entries were found in this file. Select a standard .env file.",
      );
      return false;
    }
    setStagedPath(null);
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
    return true;
  };

  const resetForInput = () => {
    setPreviewing(false);
    setParseError(null);
    setImportError(null);
    setConflictCandidates([]);
    wipeSecretMemory();
  };

  const handleFile = async (file: File | null | undefined) => {
    if (!file) return;
    resetForInput();
    const epoch = readEpochRef.current;
    try {
      const content = await file.text();
      if (!openRef.current || epoch !== readEpochRef.current) return;
      stageParsedContent(file.name, content);
    } catch (error) {
      if (!openRef.current || epoch !== readEpochRef.current) return;
      wipeSecretMemory();
      setParseError(
        error instanceof Error
          ? error.message
          : "Guard could not read this file. Drop a UTF-8 .env file and try again.",
      );
    }
  };

  const handleParsedContent = (content: string) => {
    resetForInput();
    stageParsedContent("pasted contents", content);
  };

  const toggleRow = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const finishImport = (answer: VaultImportResponse) => {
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
    setStagedPath(null);
    setResult(answer);
    setStep("done");
  };

  const handleImportError = (error: unknown) => {
    if (error instanceof VaultApiError && error.partialResult) {
      onImported(error.partialResult.references);
    }
    setImportError(
      error instanceof VaultApiError
        ? error.message
        : "Guard could not seal these entries into your OS keychain. Check that the local daemon is running and try again.",
    );
  };

  const handleImport = async () => {
    if (!scopeValid || selectedRows.length === 0) return;

    if (stagedPath) {
      setImporting(true);
      setImportError(null);
      setProgress({ done: 0, total: selectedRows.length });
      try {
        const answer = await commitVaultEnvPath({
          path: stagedPath.filePath,
          contentDigest: stagedPath.fileDigest,
          scope: normalizedScope,
          keys: selectedRows.map((row) => row.normalizedName),
          overwrite,
        });
        setProgress({ done: selectedRows.length, total: selectedRows.length });
        finishImport(answer);
      } catch (error) {
        handleImportError(error);
      } finally {
        setImporting(false);
      }
      return;
    }

    if (!valuesRef.current) return;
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
      finishImport(answer);
    } catch (error) {
      handleImportError(error);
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

  return (
    <VaultDialogShell
      open={open}
      busy={importing}
      titleId="vault-env-import-title"
      title={`Import a .env file into ${storeName}`}
      subtitle="Your local Guard daemon reads and seals values directly over 127.0.0.1 — never shown, logged, or stored in your browser."
      closeLabel="Close import dialog"
      initialFocusRef={step === "done" ? doneButtonRef : undefined}
      initialFocusKey={step}
      onClose={handleClose}
      headerFooter={
        <ol
          className="mt-5 grid grid-cols-3 gap-2 text-xs font-semibold text-brand-dark/50"
          aria-label="Import steps"
        >
          {[
            { id: "select", label: "Choose .env" },
            { id: "review", label: "Review keys" },
            { id: "done", label: "Clean up" },
          ].map((item, index) => {
            const active = step === item.id;
            const complete =
              (step === "review" && index === 0) ||
              (step === "done" && index < 2);
            return (
              <li
                key={item.id}
                className={`border-t-2 pt-2 ${
                  active
                    ? "border-brand-blue text-brand-dark"
                    : complete
                      ? "border-emerald-600 text-emerald-700"
                      : "border-brand-dark/15"
                }`}
              >
                <span className="font-mono">0{index + 1}</span>{" "}
                <span className="ml-1 hidden sm:inline">{item.label}</span>
              </li>
            );
          })}
        </ol>
      }
    >
      {step === "select" ? (
        <EnvSelectStep
          normalizedScope={normalizedScope}
          parseError={parseError}
          previewing={previewing}
          conflictCandidates={conflictCandidates}
          onPreviewPath={(path) => void handlePreviewPath(path)}
          onSelectFile={(file) => void handleFile(file)}
          onPasteContent={handleParsedContent}
        />
      ) : null}

      {step === "review" && summary ? (
        <EnvReviewStep
          summary={summary}
          daemonHosted={Boolean(stagedPath)}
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
            setStagedPath(null);
            setSummary(null);
            setImportError(null);
            setStep("select");
          }}
          onCancel={handleClose}
          onImport={() => void handleImport()}
        />
      ) : null}

      {step === "done" && result ? (
        <EnvDoneStep
          result={result}
          templateText={templateText}
          doneButtonRef={doneButtonRef}
          onDone={handleClose}
        />
      ) : null}
    </VaultDialogShell>
  );
}
