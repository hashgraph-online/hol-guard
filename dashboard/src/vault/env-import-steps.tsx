import { useRef, useState } from "react";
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
  const [pasteText, setPasteText] = useState("");
  const fileInputRef = useRef<HTMLInputElement | null>(null);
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
          Dotfiles hide in the file dialog by default — press{" "}
          <kbd className="rounded border border-brand-dark/15 bg-white px-1 font-sans text-[11px] font-semibold">
            ⌘⇧.
          </kbd>{" "}
          on macOS or{" "}
          <kbd className="rounded border border-brand-dark/15 bg-white px-1 font-sans text-[11px] font-semibold">
            Ctrl+H
          </kbd>{" "}
          on Linux to reveal <code className="font-mono">.env</code>, or paste
          the file contents below instead.
        </p>
        <input
          ref={fileInputRef}
          type="file"
          className="sr-only"
          aria-label="Choose .env file"
          onChange={(event) => {
            const picked = event.target.files?.[0];
            event.target.value = "";
            onSelectFile(picked);
          }}
        />
        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          className="mt-5 inline-flex min-h-11 items-center gap-2 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark focus:outline-none focus:ring-2 focus:ring-brand-blue/40 focus:ring-offset-2"
        >
          <HiMiniArrowUpTray className="h-4 w-4" aria-hidden="true" />
          Choose .env file
        </button>
      </div>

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
          copy everything, and paste it here. The text is parsed locally in
          memory and cleared immediately — nothing is stored or shown back.
        </p>
        <textarea
          value={pasteText}
          onChange={(event) => setPasteText(event.target.value)}
          rows={5}
          autoComplete="off"
          spellCheck={false}
          placeholder="KEY=value"
          aria-label="Paste .env file contents"
          className="mt-2.5 w-full rounded-lg border border-brand-dark/15 bg-white p-2.5 font-mono text-[11px] leading-5 text-brand-dark outline-none placeholder:text-brand-dark/40 focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
        />
        <button
          type="button"
          disabled={!pasteText.trim()}
          onClick={() => {
            const content = pasteText;
            setPasteText("");
            onPasteContent(content);
          }}
          className="mt-2 inline-flex min-h-10 items-center gap-1.5 rounded-lg bg-brand-blue px-3 text-xs font-semibold text-white hover:bg-brand-dark disabled:opacity-50"
        >
          Parse pasted contents
        </button>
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
