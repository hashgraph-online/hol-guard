import { useState } from "react";
import {
  HiMiniArrowUpTray,
  HiMiniCheckCircle,
  HiMiniClipboardDocument,
  HiMiniCommandLine,
  HiMiniExclamationTriangle,
  HiMiniShieldCheck,
} from "react-icons/hi2";
import { Badge } from "../approval-center-primitives";
import { buildNativeReference } from "./env-parser";
import { EnvPathBrowser } from "./env-path-browser";
import {
  backendDisplayName,
  type ParsedEnvRow,
  type VaultBrowseEnvFile,
  type VaultImportResponse,
} from "./types";

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

export function EnvSelectStep({
  normalizedScope,
  parseError,
  previewing,
  conflictCandidates,
  onPreviewPath,
  onSelectFile,
  onPasteContent,
}: {
  normalizedScope: string;
  parseError: string | null;
  previewing: boolean;
  conflictCandidates: ReadonlyArray<VaultBrowseEnvFile>;
  onPreviewPath: (path: string) => void;
  onSelectFile: (file: File | null | undefined) => void;
  onPasteContent: (content: string) => void;
}) {
  const [dragActive, setDragActive] = useState(false);
  const [cliCopied, setCliCopied] = useState(false);
  const terminalCliExample = `hol-guard secrets set 'guard-secret://native/${normalizedScope}/API_TOKEN#value' --value-stdin --json`;

  return (
    <div
      className="space-y-4 px-5 py-5 sm:px-7"
      onDragOver={(event) => {
        event.preventDefault();
        setDragActive(true);
      }}
      onDragLeave={() => setDragActive(false)}
      onDrop={(event) => {
        event.preventDefault();
        setDragActive(false);
        onSelectFile(event.dataTransfer.files?.[0]);
      }}
    >
      <div>
        <p className="text-sm font-semibold text-brand-dark">
          Choose a project folder or .env file
        </p>
        <p className="mt-1 text-xs leading-5 text-brand-dark/70">
          Your local Guard daemon reads the file directly — secret values never
          enter this browser, and hidden{" "}
          <code className="font-mono">.env</code> files are always visible.
        </p>
      </div>

      <EnvPathBrowser
        busy={previewing}
        conflictCandidates={conflictCandidates}
        onPreviewPath={onPreviewPath}
      />

      {parseError ? (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-red-200 bg-red-50 p-3.5 text-xs leading-5 text-red-800"
        >
          <HiMiniExclamationTriangle
            className="mt-0.5 h-4 w-4 shrink-0 text-red-700"
            aria-hidden="true"
          />
          <p>{parseError}</p>
        </div>
      ) : null}

      <div className="flex items-start gap-2.5 rounded-xl border border-brand-dark/10 bg-surface-1/60 px-3.5 py-3 text-xs leading-5 text-brand-dark/75">
        <HiMiniShieldCheck
          className="mt-0.5 h-4 w-4 shrink-0 text-brand-blue"
          aria-hidden="true"
        />
        <p>
          <span className="font-semibold text-brand-dark">
            Daemon-only custody:
          </span>{" "}
          Only key names and byte sizes return to this page for review. Values
          seal over loopback with AES-256-GCM and zeroize in Rust RAM.
        </p>
      </div>

      <details
        className={`rounded-xl border px-4 py-3 text-xs text-brand-dark/75 ${
          dragActive
            ? "border-brand-blue bg-brand-blue/[0.06]"
            : "border-brand-dark/10 bg-surface-1/60"
        }`}
      >
        <summary className="cursor-pointer list-none font-semibold text-brand-dark [&::-webkit-details-marker]:hidden">
          <span className="inline-flex items-center gap-2">
            <HiMiniArrowUpTray
              className="h-4 w-4 text-brand-blue"
              aria-hidden="true"
            />
            Or drag a .env file here / paste contents blind
          </span>
        </summary>
        <p className="mt-2 leading-5">
          Drag a <code className="font-mono">.env</code> file anywhere onto this
          dialog, or copy its contents from your editor, click the box below,
          and paste. Pasted text is captured before display so nothing secret
          appears on screen.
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
            Prefer the terminal?
          </span>
        </summary>
        <p className="mt-2 leading-5">
          Save any single secret directly into your OS keychain without echoing
          it:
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
  const [runCopied, setRunCopied] = useState(false);
  const runCommand =
    "hol-guard secrets run --env-file .env.guard -- npm test";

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
            Sealed into {backendDisplayName(result.backend)}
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
          Next steps to keep your project clean
        </h3>
        <ol className="divide-y divide-brand-dark/10 text-xs leading-5 text-brand-dark/80">
          <li className="py-3">
            <p className="font-semibold text-brand-dark">
              1. Copy a value-free reference map (.env.guard)
            </p>
            <p className="mt-1">
              Keep key names and{" "}
              <code className="font-mono">guard-secret://</code> handles in your
              project without plaintext credentials.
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
              2. Remove plaintext values from .env
            </p>
            <p className="mt-1">
              Once your project uses Vault references, scrub plaintext keys from{" "}
              <code className="font-mono">.env</code> (and keep{" "}
              <code className="font-mono">.env*</code> in{" "}
              <code className="font-mono">.gitignore</code>) so coding agents
              cannot read an old copy on disk.
            </p>
          </li>
          <li className="py-3">
            <p className="font-semibold text-brand-dark">
              3. Run commands without exposing keys to agents or undeclared hosts
            </p>
            <p className="mt-1">
              Set each secret&apos;s allowed HTTPS hosts via{" "}
              <strong className="font-semibold text-brand-dark">Egress</strong>,
              then launch commands through the local Vault broker:
            </p>
            <code className="mt-2 block overflow-x-auto rounded-lg border border-brand-dark/10 bg-white p-2.5 font-mono text-[11px] text-brand-dark">
              {runCommand}
            </code>
            <button
              type="button"
              onClick={async () => {
                try {
                  await navigator.clipboard?.writeText(runCommand);
                  setRunCopied(true);
                } catch {
                  setRunCopied(false);
                }
              }}
              className="mt-2 inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1"
            >
              <HiMiniClipboardDocument
                className="h-4 w-4"
                aria-hidden="true"
              />
              {runCopied ? "Copied run command" : "Copy run command"}
            </button>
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
