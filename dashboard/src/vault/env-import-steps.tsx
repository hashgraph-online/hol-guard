import { useRef, useState } from "react";
import {
  HiMiniArrowUpTray,
  HiMiniCheckCircle,
  HiMiniClipboardDocument,
  HiMiniCommandLine,
  HiMiniDocumentText,
  HiMiniExclamationTriangle,
  HiMiniFolderOpen,
  HiMiniShieldCheck,
} from "react-icons/hi2";
import { Badge } from "../approval-center-primitives";
import { findEnvCandidates, type EnvFolderMatch } from "./env-folder";
import { buildNativeReference } from "./env-parser";
import {
  backendDisplayName,
  type ParsedEnvRow,
  type VaultImportResponse,
} from "./types";

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

export function EnvSelectStep({
  normalizedScope,
  parseError,
  onSelectFile,
  onPasteContent,
}: {
  normalizedScope: string;
  parseError: string | null;
  onSelectFile: (file: File | null | undefined) => void;
  onPasteContent: (content: string) => void;
}) {
  const [dragActive, setDragActive] = useState(false);
  const [cliCopied, setCliCopied] = useState(false);
  const [folderMatches, setFolderMatches] = useState<EnvFolderMatch[]>([]);
  const [folderNotice, setFolderNotice] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  const clearFolderState = () => {
    setFolderMatches([]);
    setFolderNotice(null);
  };

  const handleFolderPick = (files: File[]) => {
    setFolderMatches([]);
    if (files.length === 0) return;
    const matches = findEnvCandidates(files);
    if (matches.length === 0) {
      setFolderNotice(
        "No .env file was found in that folder. Pick the project folder that contains it, or paste the file contents below.",
      );
      return;
    }
    setFolderNotice(null);
    if (matches.length === 1) {
      onSelectFile(matches[0].file);
      return;
    }
    setFolderMatches(matches);
  };
  const terminalCliExample = `hol-guard secrets set 'guard-secret://native/${normalizedScope}/API_TOKEN#value' --value-stdin --json`;

  return (
    <div className="space-y-5 px-5 py-6 sm:px-7">
      <div
        onDragOver={(event) => {
          event.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(event) => {
          event.preventDefault();
          setDragActive(false);
          clearFolderState();
          onSelectFile(event.dataTransfer.files?.[0]);
        }}
        className={`rounded-2xl border-2 border-dashed p-6 text-center transition-colors sm:p-8 ${
          dragActive
            ? "border-brand-blue bg-brand-blue/[0.06]"
            : "border-brand-dark/20 bg-surface-1/70"
        }`}
      >
        <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-white text-brand-blue ring-1 ring-brand-dark/10">
          <HiMiniArrowUpTray className="h-6 w-6" aria-hidden="true" />
        </span>
        <p className="mt-4 text-base font-semibold text-brand-dark">
          Drop a .env file here, or choose one from disk
        </p>
        <p className="mx-auto mt-1.5 max-w-md text-xs leading-5 text-brand-dark/70">
          Supports <code className="font-mono">.env</code>,{" "}
          <code className="font-mono">.env.local</code>, and standard{" "}
          <code className="font-mono">export KEY=VALUE</code> lines up to 512
          KB. Guard reads key names only for preview.
        </p>
        <p className="mx-auto mt-2 max-w-md text-xs leading-5 text-brand-dark/60">
          <code className="font-mono">.env</code> files are hidden, so the file
          dialog may not show them. Choosing the project{" "}
          <span className="font-semibold text-brand-dark/80">folder</span>{" "}
          instead always works — Guard finds hidden files inside it
          automatically.
        </p>
        <input
          ref={fileInputRef}
          type="file"
          className="sr-only"
          aria-label="Choose .env file"
          onChange={(event) => {
            const picked = event.target.files?.[0];
            event.target.value = "";
            clearFolderState();
            onSelectFile(picked);
          }}
        />
        <input
          ref={folderInputRef}
          type="file"
          className="sr-only"
          aria-label="Choose the folder containing your .env file"
          {...{ webkitdirectory: "" }}
          onChange={(event) => {
            const files = Array.from(event.target.files ?? []);
            event.target.value = "";
            handleFolderPick(files);
          }}
        />
        <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex min-h-11 items-center gap-2 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark focus:outline-none focus:ring-2 focus:ring-brand-blue/40 focus:ring-offset-2"
          >
            <HiMiniArrowUpTray className="h-4 w-4" aria-hidden="true" />
            Choose .env file
          </button>
          <button
            type="button"
            onClick={() => folderInputRef.current?.click()}
            className="inline-flex min-h-11 items-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-surface-1 focus:outline-none focus:ring-2 focus:ring-brand-blue/40 focus:ring-offset-2"
          >
            <HiMiniFolderOpen className="h-4 w-4 text-brand-blue" aria-hidden="true" />
            Choose project folder
          </button>
        </div>
      </div>

      {folderNotice ? (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900"
        >
          <HiMiniExclamationTriangle
            className="mt-0.5 h-5 w-5 shrink-0 text-amber-700"
            aria-hidden="true"
          />
          <p>{folderNotice}</p>
        </div>
      ) : null}

      {folderMatches.length > 1 ? (
        <div className="rounded-xl border border-brand-dark/10 bg-white p-4">
          <p className="text-sm font-semibold text-brand-dark">
            Found {folderMatches.length} .env files in that folder — choose one
            to import:
          </p>
          <ul className="mt-2.5 divide-y divide-brand-dark/10">
            {folderMatches.map((match) => (
              <li key={match.relativePath}>
                <button
                  type="button"
                  onClick={() => {
                    setFolderMatches([]);
                    onSelectFile(match.file);
                  }}
                  className="flex min-h-11 w-full items-center gap-2 py-2.5 text-left font-mono text-xs text-brand-dark hover:text-brand-blue"
                >
                  <HiMiniDocumentText
                    className="h-4 w-4 shrink-0 text-brand-blue"
                    aria-hidden="true"
                  />
                  {match.relativePath}
                </button>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {parseError ? (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-800"
        >
          <HiMiniExclamationTriangle
            className="mt-0.5 h-5 w-5 shrink-0 text-red-700"
            aria-hidden="true"
          />
          <p>{parseError}</p>
        </div>
      ) : null}

      <div className="divide-y divide-brand-dark/10 rounded-xl border border-brand-dark/10 bg-white px-4">
        {[
          [
            "Never displayed",
            "Even during preview, every value stays masked — Guard shows only key names and byte sizes.",
          ],
          [
            "Never leaves 127.0.0.1",
            "Sent directly to your local Rust resident over loopback and sealed with AES-256-GCM inside your OS keychain.",
          ],
          [
            "Wiped from memory",
            "Temporary browser memory clears automatically on completion, cancel, or closing this tab.",
          ],
        ].map(([title, detail]) => (
          <div
            key={title}
            className="flex items-start gap-3 py-3 text-xs leading-5"
          >
            <HiMiniShieldCheck
              className="mt-0.5 h-4 w-4 shrink-0 text-brand-blue"
              aria-hidden="true"
            />
            <p className="text-brand-dark/75">
              <span className="font-semibold text-brand-dark">{title}:</span>{" "}
              {detail}
            </p>
          </div>
        ))}
      </div>

      <details className="rounded-xl border border-brand-dark/10 bg-surface-1/60 px-4 py-3 text-xs text-brand-dark/75">
        <summary className="cursor-pointer list-none font-semibold text-brand-dark [&::-webkit-details-marker]:hidden">
          <span className="inline-flex items-center gap-2">
            <HiMiniClipboardDocument
              className="h-4 w-4 text-brand-blue"
              aria-hidden="true"
            />
            Can&apos;t pick a hidden file? Paste the file contents instead
          </span>
        </summary>
        <p className="mt-2 leading-5">
          Open the <code className="font-mono">.env</code> file in your editor,
          copy everything, click the box below, and paste. Nothing appears on
          screen — the text is captured before it can display, parsed locally
          in memory, and cleared immediately.
        </p>
        <textarea
          value=""
          rows={2}
          autoComplete="off"
          spellCheck={false}
          placeholder="Click here and paste — nothing will be shown"
          aria-label="Paste .env file contents; pasted text is never displayed"
          onPaste={(event) => {
            event.preventDefault();
            const content = event.clipboardData.getData("text/plain");
            if (content.trim()) {
              clearFolderState();
              onPasteContent(content);
            }
          }}
          onChange={() => {}}
          className="mt-2.5 w-full cursor-pointer rounded-lg border border-dashed border-brand-blue/50 bg-white p-2.5 text-[11px] leading-5 text-brand-dark outline-none placeholder:text-brand-dark/50 focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
        />
      </details>

      <details className="rounded-xl border border-brand-dark/10 bg-surface-1/60 px-4 py-3 text-xs text-brand-dark/75">
        <summary className="cursor-pointer list-none font-semibold text-brand-dark [&::-webkit-details-marker]:hidden">
          <span className="inline-flex items-center gap-2">
            <HiMiniCommandLine
              className="h-4 w-4 text-brand-blue"
              aria-hidden="true"
            />
            Prefer not to open a .env file in your browser? Use the terminal
            instead
          </span>
        </summary>
        <p className="mt-2 leading-5">
          Pipe or enter any single secret directly into the OS keychain from
          your terminal without echoing it:
        </p>
        <code className="mt-2 block overflow-x-auto rounded-lg border border-brand-dark/10 bg-white p-2.5 font-mono text-[11px] text-brand-dark">
          {terminalCliExample}
        </code>
        <button
          type="button"
          onClick={async () => {
            try {
              await navigator.clipboard?.writeText(terminalCliExample);
              setCliCopied(true);
            } catch {
              setCliCopied(false);
            }
          }}
          className="mt-2 inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1"
        >
          <HiMiniClipboardDocument className="h-4 w-4" aria-hidden="true" />
          {cliCopied ? "Copied CLI command" : "Copy CLI command"}
        </button>
      </details>
    </div>
  );
}

type RowBadgeInfo = {
  label: string;
  tone: "default" | "success" | "warning" | "destructive";
};

function rowBadge(
  row: ParsedEnvRow,
  existsInVault: boolean,
  overwrite: boolean,
): RowBadgeInfo {
  if (row.status === "valid") {
    if (!existsInVault) return { label: "Ready", tone: "success" };
    if (overwrite) return { label: "Will overwrite", tone: "warning" };
    return { label: "Already in Vault", tone: "default" };
  }
  if (row.status === "empty") {
    return { label: "Empty · skipped", tone: "default" };
  }
  if (row.status === "duplicate") {
    return { label: "Duplicate · superseded", tone: "default" };
  }
  return { label: "Needs attention", tone: "destructive" };
}

export function EnvPreviewRow({
  row,
  scope,
  scopeValid,
  checked,
  existsInVault,
  overwrite,
  disabled,
  onToggle,
}: {
  row: ParsedEnvRow;
  scope: string;
  scopeValid: boolean;
  checked: boolean;
  existsInVault: boolean;
  overwrite: boolean;
  disabled: boolean;
  onToggle: () => void;
}) {
  const selectable = row.status === "valid";
  const badge = rowBadge(row, existsInVault, overwrite);

  return (
    <div className="flex items-start gap-3 px-3.5 py-3 text-xs">
      <input
        type="checkbox"
        checked={selectable && checked}
        disabled={!selectable || disabled}
        onChange={onToggle}
        aria-label={`Select ${row.rawKey}`}
        className="mt-1 h-4 w-4 shrink-0 rounded border-brand-dark/30 text-brand-blue focus:ring-brand-blue disabled:opacity-40"
      />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="truncate font-mono text-sm font-semibold text-brand-dark">
            {row.rawKey}
          </span>
          <span className="font-mono text-[11px] text-brand-dark/55">
            line {row.line} · {formatBytes(row.valueByteLength)} · hidden
          </span>
        </div>
        {selectable && scopeValid ? (
          <p className="mt-0.5 truncate font-mono text-[11px] text-brand-dark/60">
            {buildNativeReference(scope, row.normalizedName)}
          </p>
        ) : row.reason ? (
          <p className="mt-0.5 text-xs text-brand-dark/70">{row.reason}</p>
        ) : null}
      </div>
      <Badge tone={badge.tone}>{badge.label}</Badge>
    </div>
  );
}

export function EnvDoneStep({
  result,
  templateText,
  doneButtonRef,
  onDone,
}: {
  result: VaultImportResponse;
  templateText: string;
  doneButtonRef: React.RefObject<HTMLButtonElement | null>;
  onDone: () => void;
}) {
  const [templateCopied, setTemplateCopied] = useState(false);

  return (
    <div className="space-y-5 px-5 py-6 sm:px-7">
      <div
        role="status"
        className="flex items-start gap-3 rounded-xl border border-emerald-200 bg-emerald-50 p-4"
      >
        <HiMiniCheckCircle
          className="mt-0.5 h-6 w-6 shrink-0 text-emerald-700"
          aria-hidden="true"
        />
        <div>
          <p className="text-sm font-semibold text-emerald-950">
            Sealed into {backendDisplayName(result.backend)} — browser memory
            cleared
          </p>
          <p className="mt-1 text-xs leading-5 text-emerald-900">
            <strong className="font-mono tabular-nums">
              {result.imported_count}
            </strong>{" "}
            new ·{" "}
            <strong className="font-mono tabular-nums">
              {result.overwritten_count}
            </strong>{" "}
            updated ·{" "}
            <strong className="font-mono tabular-nums">
              {result.skipped_count}
            </strong>{" "}
            skipped ·{" "}
            <strong className="font-mono tabular-nums">
              {result.failed_count}
            </strong>{" "}
            failed. Zero secret values remain in this tab.
          </p>
        </div>
      </div>

      <div className="space-y-3 rounded-xl border border-brand-dark/10 bg-surface-1/60 p-4 sm:p-5">
        <h3 className="text-sm font-semibold text-brand-dark">
          Recommended next steps to protect your project
        </h3>
        <ol className="divide-y divide-brand-dark/10 text-xs leading-5 text-brand-dark/80">
          <li className="py-3">
            <p className="font-semibold text-brand-dark">
              1. Copy a value-free reference map (.env.guard)
            </p>
            <p className="mt-1">
              Keep key names and{" "}
              <code className="font-mono">guard-secret://</code> handles in your
              project without any plaintext credentials.
            </p>
            {templateText ? (
              <div className="mt-2.5">
                <pre className="max-h-36 overflow-auto rounded-lg border border-brand-dark/10 bg-white p-2.5 font-mono text-[11px] leading-5 text-brand-dark">
                  {templateText}
                </pre>
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      await navigator.clipboard?.writeText(templateText);
                      setTemplateCopied(true);
                    } catch {
                      setTemplateCopied(false);
                    }
                  }}
                  className="mt-2 inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1"
                >
                  <HiMiniClipboardDocument
                    className="h-4 w-4"
                    aria-hidden="true"
                  />
                  {templateCopied
                    ? "Copied reference map"
                    : "Copy value-free reference map"}
                </button>
              </div>
            ) : null}
          </li>
          <li className="py-3">
            <p className="font-semibold text-brand-dark">
              2. Scrub or remove the plaintext .env file
            </p>
            <p className="mt-1">
              Once you confirm your apps work with Vault references, remove
              plaintext secrets from <code className="font-mono">.env</code>{" "}
              (and ensure <code className="font-mono">.env*</code> stays in{" "}
              <code className="font-mono">.gitignore</code>) so agents cannot
              read an old copy on disk.
            </p>
          </li>
        </ol>
      </div>

      <div className="flex justify-end border-t border-brand-dark/10 pt-4">
        <button
          ref={doneButtonRef}
          type="button"
          onClick={onDone}
          className="min-h-11 rounded-lg bg-brand-dark px-5 py-2.5 text-sm font-semibold text-white hover:bg-brand-blue"
        >
          Done
        </button>
      </div>
    </div>
  );
}
