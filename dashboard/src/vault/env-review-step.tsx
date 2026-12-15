import {
  HiMiniExclamationTriangle,
  HiMiniLockClosed,
} from "react-icons/hi2";
import { EnvPreviewRow, formatBytes } from "./env-import-steps";
import { buildNativeReference } from "./env-parser";
import type { ParsedEnvRow, ParsedEnvSummary } from "./types";

type EnvReviewStepProps = {
  summary: ParsedEnvSummary;
  daemonHosted: boolean;
  storeName: string;
  scope: string;
  normalizedScope: string;
  scopeValid: boolean;
  overwrite: boolean;
  validRows: ReadonlyArray<ParsedEnvRow>;
  selectedRows: ReadonlyArray<ParsedEnvRow>;
  selectedIds: ReadonlySet<string>;
  existingSet: ReadonlySet<string>;
  existingCollisionCount: number;
  importing: boolean;
  progress: { done: number; total: number };
  importError: string | null;
  onChangeScope: (value: string) => void;
  onChangeOverwrite: (value: boolean) => void;
  onToggleRow: (id: string) => void;
  onSelectAll: () => void;
  onClearSelection: () => void;
  onPickDifferentFile: () => void;
  onCancel: () => void;
  onImport: () => void;
};

export function EnvReviewStep({
  summary,
  daemonHosted,
  storeName,
  scope,
  normalizedScope,
  scopeValid,
  overwrite,
  validRows,
  selectedRows,
  selectedIds,
  existingSet,
  existingCollisionCount,
  importing,
  progress,
  importError,
  onChangeScope,
  onChangeOverwrite,
  onToggleRow,
  onSelectAll,
  onClearSelection,
  onPickDifferentFile,
  onCancel,
  onImport,
}: EnvReviewStepProps) {
  return (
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
          onClick={onPickDifferentFile}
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
            onChange={(event) => onChangeScope(event.target.value)}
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
              onChange={(event) => onChangeOverwrite(event.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-brand-dark/30 text-brand-blue focus:ring-brand-blue"
            />
            <span>
              <strong className="block text-sm font-semibold text-brand-dark">
                Overwrite existing keys
              </strong>
              Off by default so keys already in {storeName} are safely skipped
              unless you opt in.
            </span>
          </label>
        </div>
      </div>

      {!scopeValid ? (
        <p className="text-xs text-red-700" role="alert">
          Scope must use letters, numbers, periods, underscores, or hyphens and
          be 63 bytes or fewer.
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
              onClick={onSelectAll}
              className="min-h-9 rounded-lg px-2.5 text-xs font-semibold text-brand-blue hover:bg-surface-1 disabled:opacity-40"
            >
              Select all
            </button>
            <button
              type="button"
              disabled={importing || selectedIds.size === 0}
              onClick={onClearSelection}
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
                  buildNativeReference(normalizedScope, row.normalizedName),
                )
              }
              overwrite={overwrite}
              disabled={importing}
              onToggle={() => onToggleRow(row.id)}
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
          {daemonHosted
            ? "Values stay in the local daemon — never loaded into this browser."
            : "Values remain hidden and clear immediately when done."}
        </p>
        <div className="flex shrink-0 justify-end gap-3">
          <button
            type="button"
            disabled={importing}
            onClick={onCancel}
            className="min-h-11 whitespace-nowrap rounded-lg px-4 py-2.5 text-sm font-semibold text-brand-dark/70 hover:bg-surface-1 disabled:opacity-40"
          >
            {daemonHosted ? "Cancel" : "Cancel & clear memory"}
          </button>
          <button
            type="button"
            disabled={importing || !scopeValid || selectedRows.length === 0}
            onClick={onImport}
            className="inline-flex min-h-11 shrink-0 items-center gap-2 whitespace-nowrap rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-45"
          >
            <HiMiniLockClosed className="h-4 w-4 shrink-0" aria-hidden="true" />
            Seal {selectedRows.length} secret
            {selectedRows.length === 1 ? "" : "s"}
          </button>
        </div>
      </div>
    </div>
  );
}
