import { f as fetchWithGuardAuth, bW as isGuardDemoMode, r as reactExports, j as jsxRuntimeExports, X as HiMiniArrowUpTray, aG as HiMiniExclamationTriangle, x as HiMiniShieldCheck, b as HiMiniCommandLine, ai as HiMiniClipboardDocument, a0 as HiMiniCheckCircle, B as Badge, w as HiMiniLockClosed, aB as HiMiniXMark, cZ as HiMiniInformationCircle, k as HiMiniArrowPath, h as HiMiniMagnifyingGlass, c_ as HiMiniTrash, c$ as HiMiniKey, H as HiMiniPlus, $ as HiMiniDocumentText, W as WorkspacePageHeader, A as ActionButton, bJ as HiMiniArrowTopRightOnSquare, aD as HiMiniCloud } from "../guard-dashboard.js";
import { B as BrandHero, b as BrandHeroBadge, a as BrandHeroFacts } from "./brand-hero-COty1p6U.js";
const MAX_ENV_FILE_BYTES = 512 * 1024;
const MAX_SECRET_VALUE_BYTES = 16 * 1024;
const MAX_ENV_ROWS = 500;
const SEGMENT_PATTERN = /^[A-Za-z0-9._-]+$/;
const ENCODER = new TextEncoder();
function utf8ByteLength(value) {
  return ENCODER.encode(value).length;
}
function isValidVaultSegment(value, allowLatest = true) {
  return value.length > 0 && utf8ByteLength(value) <= 63 && value !== "." && value !== ".." && SEGMENT_PATTERN.test(value) && (allowLatest || value !== "latest");
}
function encodeVaultSegment(value) {
  return encodeURIComponent(value).replace(
    /[!'()*~]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`
  );
}
function buildNativeReference(scope, name, field = "value") {
  return `guard-secret://native/${encodeVaultSegment(scope)}/${encodeVaultSegment(name)}#${encodeVaultSegment(field)}`;
}
function hasControlChars(value) {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 31 || code >= 127 && code <= 159) {
      return true;
    }
  }
  return false;
}
function scanQuotedValue(rawRight, lines, startNextLine) {
  const trimmedStart = rawRight.trimStart();
  const quoteChar = trimmedStart[0];
  let out = "";
  let escaped = false;
  let lineText = trimmedStart.slice(1);
  let nextLineIndex = startNextLine;
  for (; ; ) {
    for (let i = 0; i < lineText.length; i += 1) {
      const ch = lineText[i];
      if (quoteChar === '"' && escaped) {
        if (ch === "n") out += "\n";
        else if (ch === "r") out += "\r";
        else if (ch === "t") out += "	";
        else if (ch === '"' || ch === "\\" || ch === "$") out += ch;
        else out += `\\${ch}`;
        escaped = false;
        continue;
      }
      if (quoteChar === '"' && ch === "\\") {
        escaped = true;
        continue;
      }
      if (ch === quoteChar) {
        const trailing = lineText.slice(i + 1).trimStart();
        const invalidTrailing = trailing.length > 0 && !trailing.startsWith("#");
        return {
          value: out,
          unclosedQuote: false,
          invalidTrailing,
          nextLineIndex
        };
      }
      out += ch;
    }
    if (quoteChar === '"' && escaped) {
      out += "\\";
      escaped = false;
    }
    if (nextLineIndex >= lines.length) {
      return {
        value: out,
        unclosedQuote: true,
        invalidTrailing: false,
        nextLineIndex
      };
    }
    out += "\n";
    lineText = lines[nextLineIndex];
    nextLineIndex += 1;
  }
}
function stripInlineComment(value) {
  for (let i = 0; i < value.length; i += 1) {
    if (value[i] === "#" && (i === 0 || /\s/.test(value[i - 1]))) {
      return value.slice(0, i).trimEnd();
    }
  }
  return value.trimEnd();
}
function parseRawValue(rawRight, lines, nextLineIndex) {
  const trimmedStart = rawRight.trimStart();
  if (!trimmedStart) {
    return {
      value: "",
      unclosedQuote: false,
      invalidTrailing: false,
      nextLineIndex
    };
  }
  if (trimmedStart[0] === '"' || trimmedStart[0] === "'") {
    return scanQuotedValue(trimmedStart, lines, nextLineIndex);
  }
  return {
    value: stripInlineComment(trimmedStart),
    unclosedQuote: false,
    invalidTrailing: false,
    nextLineIndex
  };
}
function parseDotEnvContent(fileName, content) {
  const cleaned = content.startsWith("\uFEFF") ? content.slice(1) : content;
  const fileByteLength = utf8ByteLength(cleaned);
  if (fileByteLength > MAX_ENV_FILE_BYTES) {
    throw new Error(
      `This file is larger than the ${Math.round(MAX_ENV_FILE_BYTES / 1024)} KB import limit. Split it or select a standard .env file.`
    );
  }
  const lines = cleaned.split(/\r?\n/);
  const rows = [];
  const values = /* @__PURE__ */ new Map();
  const lastValidRowIndexByName = /* @__PURE__ */ new Map();
  let truncated = false;
  let i = 0;
  while (i < lines.length) {
    const startLine = i + 1;
    const rawLine = lines[i];
    i += 1;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const withoutExport = trimmed.startsWith("export ") ? trimmed.slice("export ".length).trimStart() : trimmed;
    const eqIndex = withoutExport.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }
    if (rows.length >= MAX_ENV_ROWS) {
      values.clear();
      throw new Error(
        `This file has more than ${MAX_ENV_ROWS} KEY=VALUE entries. Split it into smaller .env files before importing so no keys are omitted.`
      );
    }
    const rawKey = withoutExport.slice(0, eqIndex).trim();
    const rawRight = withoutExport.slice(eqIndex + 1);
    const parsed = parseRawValue(rawRight, lines, i);
    i = parsed.nextLineIndex;
    const id = `env-row-${startLine}-${rows.length}`;
    const valueByteLength = utf8ByteLength(parsed.value);
    const normalizedName = rawKey;
    const validKey = isValidVaultSegment(normalizedName, false);
    if (validKey) {
      const previousIndex = lastValidRowIndexByName.get(normalizedName);
      if (previousIndex !== void 0) {
        const previous = rows[previousIndex];
        values.delete(previous.id);
        rows[previousIndex] = {
          ...previous,
          status: "duplicate",
          reason: `Superseded by a later definition of ${normalizedName} on line ${startLine}.`
        };
        lastValidRowIndexByName.delete(normalizedName);
      }
    }
    let row;
    if (!validKey) {
      row = {
        id,
        line: startLine,
        rawKey,
        normalizedName,
        valueByteLength,
        status: "invalid_key",
        reason: 'Key name must use letters, numbers, ".", "_", or "-", be 63 bytes or fewer, and cannot be "latest".'
      };
    } else if (parsed.invalidTrailing) {
      row = {
        id,
        line: startLine,
        rawKey,
        normalizedName,
        valueByteLength,
        status: "invalid_syntax",
        reason: "Unexpected text after the closing quote. Wrap the entire value in quotes or add a space before # comments."
      };
    } else if (parsed.value.length === 0) {
      row = {
        id,
        line: startLine,
        rawKey,
        normalizedName,
        valueByteLength: 0,
        status: "empty",
        reason: "Empty values are skipped."
      };
    } else if (parsed.unclosedQuote || hasControlChars(parsed.value)) {
      row = {
        id,
        line: startLine,
        rawKey,
        normalizedName,
        valueByteLength,
        status: "control_chars",
        reason: "Multiline values and control characters are not supported by the native keychain format. Base64-encode multiline keys before importing."
      };
    } else if (valueByteLength > MAX_SECRET_VALUE_BYTES) {
      row = {
        id,
        line: startLine,
        rawKey,
        normalizedName,
        valueByteLength,
        status: "oversized",
        reason: `Exceeds the ${Math.round(MAX_SECRET_VALUE_BYTES / 1024)} KB per-secret limit.`
      };
    } else {
      lastValidRowIndexByName.set(normalizedName, rows.length);
      values.set(id, parsed.value);
      row = {
        id,
        line: startLine,
        rawKey,
        normalizedName,
        valueByteLength,
        status: "valid"
      };
    }
    rows.push(row);
  }
  let validCount = 0;
  let duplicateCount = 0;
  let skippedCount = 0;
  let errorCount = 0;
  for (const row of rows) {
    if (row.status === "valid") validCount += 1;
    else if (row.status === "duplicate") duplicateCount += 1;
    else if (row.status === "empty") skippedCount += 1;
    else errorCount += 1;
  }
  return {
    summary: {
      fileName,
      fileByteLength,
      totalLines: lines.length,
      rows,
      validCount,
      duplicateCount,
      skippedCount,
      errorCount,
      truncated
    },
    values
  };
}
function buildReferenceTemplate(scope, entries) {
  const header = [
    "# HOL Guard Vault reference map — contains reference names only, never secret values.",
    `# Scope: ${scope}`
  ];
  const lines = entries.map(
    (entry) => `${entry.name}=${buildNativeReference(scope, entry.name, entry.field ?? "value")}`
  );
  return [...header, ...lines].join("\n");
}
const MAX_CHUNK_JSON_BYTES = 44 * 1024;
const MAX_CHUNK_ENTRIES = 25;
class VaultApiError extends Error {
  constructor(code, message, status, partialResult) {
    super(message);
    this.code = code;
    this.status = status;
    this.partialResult = partialResult;
    this.name = "VaultApiError";
  }
  code;
  status;
  partialResult;
}
function isLoopbackHost(hostname) {
  return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "::1" || hostname === "[::1]";
}
function assertLocalVaultOrigin() {
  if (isGuardDemoMode()) {
    throw new VaultApiError(
      "demo_unavailable",
      "Vault storage requires a local HOL Guard installation."
    );
  }
  if (typeof window !== "undefined" && window.location?.hostname && !isLoopbackHost(window.location.hostname)) {
    throw new VaultApiError(
      "hosted_origin_blocked",
      "For your security, Vault .env import is only available on the local loopback dashboard (127.0.0.1)."
    );
  }
}
function readErrorCode(body, fallback) {
  if (body !== null && typeof body === "object" && "error" in body && typeof body.error === "string" && /^[a-z0-9_]{1,120}$/.test(body.error)) {
    return body.error;
  }
  return fallback;
}
function friendlyErrorMessage(code, status) {
  if (status === 404) {
    return "Your local Guard daemon does not expose Vault routes yet. Update or restart HOL Guard to enable native .env import.";
  }
  if (status === 401 || status === 403) {
    return "This Vault action requires an active local dashboard session on 127.0.0.1. Refresh the dashboard from `hol-guard dashboard` and try again.";
  }
  switch (code) {
    case "native_secret_store_unavailable":
      return "Your operating system's secure keychain is locked or unavailable. Unlock it and try again — Guard will never fall back to plaintext storage.";
    case "native_secret_store_invalid":
      return "One of the selected values could not be stored in the OS keychain (empty, over 16 KB, or containing control characters).";
    case "native_secret_store_delete_verification_failed":
      return "Guard could not confirm that the secret was removed from your OS keychain. Check keychain access and retry.";
    case "vault_import_duplicate_name":
      return "Duplicate key names were found in the same import batch.";
    case "secret_reference_invalid":
      return "The scope or key name contains unsupported characters. Use letters, numbers, periods, underscores, or hyphens.";
    default:
      return "Guard could not complete the Vault request. Check that your local Guard daemon is running and try again.";
  }
}
function extractPartialImport(parsed) {
  if (parsed === null || typeof parsed !== "object") return void 0;
  const record = parsed;
  const importedCount = typeof record.imported_count === "number" ? record.imported_count : 0;
  const overwrittenCount = typeof record.overwritten_count === "number" ? record.overwritten_count : 0;
  const skippedCount = typeof record.skipped_count === "number" ? record.skipped_count : 0;
  const failedCount = typeof record.failed_count === "number" ? record.failed_count : 0;
  if (importedCount + overwrittenCount + skippedCount === 0) return void 0;
  const results = Array.isArray(record.results) ? record.results : [];
  const references = Array.isArray(record.references) ? record.references : [];
  const backend = typeof record.backend === "string" ? record.backend : "unavailable";
  return {
    ok: true,
    backend,
    scope: typeof record.scope === "string" ? record.scope : "default",
    imported_count: importedCount,
    overwritten_count: overwrittenCount,
    skipped_count: skippedCount,
    failed_count: failedCount,
    results,
    references
  };
}
async function vaultRequest(path, body, signal) {
  assertLocalVaultOrigin();
  const timeout = AbortSignal.timeout(2e4);
  const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
  const response = await fetchWithGuardAuth(path, {
    cache: "no-store",
    signal: requestSignal,
    ...body !== void 0 ? {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    } : {}
  });
  const parsed = await response.json().catch(() => null);
  if (response.ok && parsed !== null && typeof parsed === "object") {
    return parsed;
  }
  const code = readErrorCode(parsed, "vault_request_failed");
  let message = friendlyErrorMessage(code, response.status);
  const partialResult = extractPartialImport(parsed);
  if (parsed !== null && typeof parsed === "object" && "index_save_failed" in parsed && parsed.index_save_failed === true && partialResult) {
    const sealed = partialResult.imported_count + partialResult.overwritten_count;
    if (sealed > 0) {
      message = `${sealed} secret${sealed === 1 ? "" : "s"} were sealed in your OS keychain, but Guard could not update the local reference index file. Check permissions on your Guard home folder and refresh.`;
    }
  }
  throw new VaultApiError(code, message, response.status, partialResult);
}
function chunkImportEntries(scope, overwrite, entries) {
  const chunks = [];
  let current = [];
  const baseOverhead = utf8ByteLength(
    JSON.stringify({ scope, overwrite, entries: [] })
  );
  let currentBytes = baseOverhead;
  for (const entry of entries) {
    const entryBytes = utf8ByteLength(JSON.stringify(entry)) + 1;
    if (current.length > 0 && (current.length >= MAX_CHUNK_ENTRIES || currentBytes + entryBytes > MAX_CHUNK_JSON_BYTES)) {
      chunks.push(current);
      current = [];
      currentBytes = baseOverhead;
    }
    current.push(entry);
    currentBytes += entryBytes;
  }
  if (current.length > 0) {
    chunks.push(current);
  }
  return chunks;
}
function fetchVaultReferences(signal) {
  return vaultRequest(
    "/v1/vault/references",
    void 0,
    signal
  );
}
async function importVaultEnvEntries(options) {
  const chunks = chunkImportEntries(
    options.scope,
    options.overwrite,
    options.entries
  );
  let importedCount = 0;
  let overwrittenCount = 0;
  let skippedCount = 0;
  let failedCount = 0;
  let backend = "unavailable";
  let references = [];
  const results = [];
  let completed = 0;
  for (let chunkIndex = 0; chunkIndex < chunks.length; chunkIndex += 1) {
    const chunk = chunks[chunkIndex];
    try {
      const answer = await vaultRequest(
        "/v1/vault/import-env",
        {
          scope: options.scope,
          overwrite: options.overwrite,
          entries: chunk
        },
        options.signal
      );
      backend = answer.backend;
      importedCount += answer.imported_count;
      overwrittenCount += answer.overwritten_count;
      skippedCount += answer.skipped_count;
      failedCount += answer.failed_count;
      results.push(...answer.results);
      references = answer.references;
      completed += chunk.length;
      options.onProgress?.(completed, options.entries.length);
    } catch (error) {
      const chunkPartial = error instanceof VaultApiError ? error.partialResult : void 0;
      if (chunkPartial) {
        backend = chunkPartial.backend;
        importedCount += chunkPartial.imported_count;
        overwrittenCount += chunkPartial.overwritten_count;
        skippedCount += chunkPartial.skipped_count;
        failedCount += chunkPartial.failed_count;
        results.push(...chunkPartial.results);
        if (chunkPartial.references.length > 0) {
          references = chunkPartial.references;
        }
      }
      const committed = importedCount + overwrittenCount;
      const notAttempted = chunks.slice(chunkIndex + 1).reduce((sum, rest) => sum + rest.length, 0);
      const unconfirmed = chunkPartial === void 0 && !(error instanceof VaultApiError) ? chunk.length : 0;
      if (committed > 0 || chunkPartial !== void 0) {
        const code = error instanceof VaultApiError ? error.code : "vault_transport_error";
        const detail = error instanceof VaultApiError ? error.message : "Connection to the local Guard daemon was interrupted.";
        const status = error instanceof VaultApiError ? error.status : void 0;
        const summaryParts = [
          `Sealed ${committed} secret${committed === 1 ? "" : "s"}`
        ];
        if (unconfirmed > 0) {
          summaryParts.push(`${unconfirmed} unconfirmed in transit`);
        }
        if (notAttempted > 0) {
          summaryParts.push(`${notAttempted} not attempted`);
        }
        throw new VaultApiError(
          code,
          `${summaryParts.join(", ")} before stopping: ${detail}`,
          status,
          {
            ok: true,
            backend,
            scope: options.scope,
            imported_count: importedCount,
            overwritten_count: overwrittenCount,
            skipped_count: skippedCount,
            failed_count: failedCount,
            results,
            references
          }
        );
      }
      throw error;
    }
  }
  return {
    ok: true,
    backend,
    scope: options.scope,
    imported_count: importedCount,
    overwritten_count: overwrittenCount,
    skipped_count: skippedCount,
    failed_count: failedCount,
    results,
    references
  };
}
function registerVaultReference(payload, signal) {
  return vaultRequest("/v1/vault/references/register", payload, signal);
}
function deleteVaultReference(reference, signal) {
  return vaultRequest(
    "/v1/vault/references/delete",
    { reference },
    signal
  );
}
function verifyVaultReference(reference, signal) {
  return vaultRequest(
    "/v1/vault/references/verify",
    { reference },
    signal
  );
}
function backendDisplayName(backend) {
  switch (backend) {
    case "macos-keychain":
      return "macOS Keychain";
    case "windows-credential-manager":
      return "Windows Credential Manager";
    case "linux-secret-service":
      return "Linux Secret Service";
    default:
      return "OS keychain";
  }
}
function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}
function EnvSelectStep({
  normalizedScope,
  parseError,
  onSelectFile
}) {
  const [dragActive, setDragActive] = reactExports.useState(false);
  const [cliCopied, setCliCopied] = reactExports.useState(false);
  const fileInputRef = reactExports.useRef(null);
  const terminalCliExample = `hol-guard secrets set 'guard-secret://native/${normalizedScope}/API_TOKEN#value' --value-stdin --json`;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-5 px-5 py-6 sm:px-7", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "div",
      {
        onDragOver: (event) => {
          event.preventDefault();
          setDragActive(true);
        },
        onDragLeave: () => setDragActive(false),
        onDrop: (event) => {
          event.preventDefault();
          setDragActive(false);
          onSelectFile(event.dataTransfer.files?.[0]);
        },
        className: `rounded-2xl border-2 border-dashed p-6 text-center transition-colors sm:p-8 ${dragActive ? "border-brand-blue bg-brand-blue/[0.06]" : "border-brand-dark/20 bg-surface-1/70"}`,
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-white text-brand-blue ring-1 ring-brand-dark/10", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowUpTray, { className: "h-6 w-6", "aria-hidden": "true" }) }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-4 text-base font-semibold text-brand-dark", children: "Drop a .env file here, or choose one from disk" }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mx-auto mt-1.5 max-w-md text-xs leading-5 text-brand-dark/70", children: [
            "Supports ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
            ",",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env.local" }),
            ", and standard",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "export KEY=VALUE" }),
            " lines up to 512 KB. Guard reads key names only for preview."
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            "input",
            {
              ref: fileInputRef,
              type: "file",
              accept: ".env,.env.*,text/plain",
              className: "sr-only",
              "aria-label": "Choose .env file",
              onChange: (event) => {
                const picked = event.target.files?.[0];
                event.target.value = "";
                onSelectFile(picked);
              }
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsxs(
            "button",
            {
              type: "button",
              onClick: () => fileInputRef.current?.click(),
              className: "mt-5 inline-flex min-h-11 items-center gap-2 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark focus:outline-none focus:ring-2 focus:ring-brand-blue/40 focus:ring-offset-2",
              children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowUpTray, { className: "h-4 w-4", "aria-hidden": "true" }),
                "Choose .env file"
              ]
            }
          )
        ]
      }
    ),
    parseError ? /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "div",
      {
        role: "alert",
        className: "flex items-start gap-3 rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-800",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            HiMiniExclamationTriangle,
            {
              className: "mt-0.5 h-5 w-5 shrink-0 text-red-700",
              "aria-hidden": "true"
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: parseError })
        ]
      }
    ) : null,
    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "divide-y divide-brand-dark/10 rounded-xl border border-brand-dark/10 bg-white px-4", children: [
      [
        "Never displayed",
        "Even during preview, every value stays masked — Guard shows only key names and byte sizes."
      ],
      [
        "Never leaves 127.0.0.1",
        "Sent directly to your local Rust resident over loopback and sealed with AES-256-GCM inside your OS keychain."
      ],
      [
        "Wiped from memory",
        "Temporary browser memory clears automatically on completion, cancel, or closing this tab."
      ]
    ].map(([title, detail]) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "div",
      {
        className: "flex items-start gap-3 py-3 text-xs leading-5",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            HiMiniShieldCheck,
            {
              className: "mt-0.5 h-4 w-4 shrink-0 text-brand-blue",
              "aria-hidden": "true"
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-brand-dark/75", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "font-semibold text-brand-dark", children: [
              title,
              ":"
            ] }),
            " ",
            detail
          ] })
        ]
      },
      title
    )) }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { className: "rounded-xl border border-brand-dark/10 bg-surface-1/60 px-4 py-3 text-xs text-brand-dark/75", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "cursor-pointer list-none font-semibold text-brand-dark", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex items-center gap-2", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          HiMiniCommandLine,
          {
            className: "h-4 w-4 text-brand-blue",
            "aria-hidden": "true"
          }
        ),
        "Prefer not to open a .env file in your browser? Use the terminal instead"
      ] }) }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 leading-5", children: "Pipe or enter any single secret directly into the OS keychain from your terminal without echoing it:" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "mt-2 block overflow-x-auto rounded-lg border border-brand-dark/10 bg-white p-2.5 font-mono text-[11px] text-brand-dark", children: terminalCliExample }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "button",
        {
          type: "button",
          onClick: async () => {
            try {
              await navigator.clipboard?.writeText(terminalCliExample);
              setCliCopied(true);
            } catch {
              setCliCopied(false);
            }
          },
          className: "mt-2 inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1",
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniClipboardDocument, { className: "h-4 w-4", "aria-hidden": "true" }),
            cliCopied ? "Copied CLI command" : "Copy CLI command"
          ]
        }
      )
    ] })
  ] });
}
function rowBadge(row, existsInVault, overwrite) {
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
function EnvPreviewRow({
  row,
  scope,
  scopeValid,
  checked,
  existsInVault,
  overwrite,
  disabled,
  onToggle
}) {
  const selectable = row.status === "valid";
  const badge = rowBadge(row, existsInVault, overwrite);
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start gap-3 px-3.5 py-3 text-xs", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      "input",
      {
        type: "checkbox",
        checked: selectable && checked,
        disabled: !selectable || disabled,
        onChange: onToggle,
        "aria-label": `Select ${row.rawKey}`,
        className: "mt-1 h-4 w-4 shrink-0 rounded border-brand-dark/30 text-brand-blue focus:ring-brand-blue disabled:opacity-40"
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 flex-1", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-2", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "truncate font-mono text-sm font-semibold text-brand-dark", children: row.rawKey }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "font-mono text-[11px] text-brand-dark/55", children: [
          "line ",
          row.line,
          " · ",
          formatBytes(row.valueByteLength),
          " · hidden"
        ] })
      ] }),
      selectable && scopeValid ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-0.5 truncate font-mono text-[11px] text-brand-dark/60", children: buildNativeReference(scope, row.normalizedName) }) : row.reason ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-0.5 text-xs text-brand-dark/70", children: row.reason }) : null
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: badge.tone, children: badge.label })
  ] });
}
function EnvDoneStep({
  result,
  templateText,
  doneButtonRef,
  onDone
}) {
  const [templateCopied, setTemplateCopied] = reactExports.useState(false);
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-5 px-5 py-6 sm:px-7", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "div",
      {
        role: "status",
        className: "flex items-start gap-3 rounded-xl border border-emerald-200 bg-emerald-50 p-4",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            HiMiniCheckCircle,
            {
              className: "mt-0.5 h-6 w-6 shrink-0 text-emerald-700",
              "aria-hidden": "true"
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-sm font-semibold text-emerald-950", children: [
              "Sealed into ",
              backendDisplayName(result.backend),
              " — browser memory cleared"
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-xs leading-5 text-emerald-900", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-mono tabular-nums", children: result.imported_count }),
              " ",
              "new ·",
              " ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-mono tabular-nums", children: result.overwritten_count }),
              " ",
              "updated ·",
              " ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-mono tabular-nums", children: result.skipped_count }),
              " ",
              "skipped ·",
              " ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-mono tabular-nums", children: result.failed_count }),
              " ",
              "failed. Zero secret values remain in this tab."
            ] })
          ] })
        ]
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-3 rounded-xl border border-brand-dark/10 bg-surface-1/60 p-4 sm:p-5", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "text-sm font-semibold text-brand-dark", children: "Recommended next steps to protect your project" }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("ol", { className: "divide-y divide-brand-dark/10 text-xs leading-5 text-brand-dark/80", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { className: "py-3", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold text-brand-dark", children: "1. Copy a value-free reference map (.env.guard)" }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1", children: [
            "Keep key names and",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "guard-secret://" }),
            " handles in your project without any plaintext credentials."
          ] }),
          templateText ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-2.5", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("pre", { className: "max-h-36 overflow-auto rounded-lg border border-brand-dark/10 bg-white p-2.5 font-mono text-[11px] leading-5 text-brand-dark", children: templateText }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs(
              "button",
              {
                type: "button",
                onClick: async () => {
                  try {
                    await navigator.clipboard?.writeText(templateText);
                    setTemplateCopied(true);
                  } catch {
                    setTemplateCopied(false);
                  }
                },
                className: "mt-2 inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1",
                children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    HiMiniClipboardDocument,
                    {
                      className: "h-4 w-4",
                      "aria-hidden": "true"
                    }
                  ),
                  templateCopied ? "Copied reference map" : "Copy value-free reference map"
                ]
              }
            )
          ] }) : null
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { className: "py-3", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold text-brand-dark", children: "2. Scrub or remove the plaintext .env file" }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1", children: [
            "Once you confirm your apps work with Vault references, remove plaintext secrets from ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
            " ",
            "(and ensure ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env*" }),
            " stays in",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".gitignore" }),
            ") so agents cannot read an old copy on disk."
          ] })
        ] })
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex justify-end border-t border-brand-dark/10 pt-4", children: /* @__PURE__ */ jsxRuntimeExports.jsx(
      "button",
      {
        ref: doneButtonRef,
        type: "button",
        onClick: onDone,
        className: "min-h-11 rounded-lg bg-brand-dark px-5 py-2.5 text-sm font-semibold text-white hover:bg-brand-blue",
        children: "Done"
      }
    ) })
  ] });
}
function EnvReviewStep({
  summary,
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
  onImport
}) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-5 px-5 py-6 sm:px-7", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center justify-between gap-3 rounded-xl bg-surface-1 px-4 py-3 text-xs text-brand-dark/75", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-2", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          HiMiniLockClosed,
          {
            className: "h-4 w-4 text-brand-blue",
            "aria-hidden": "true"
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-mono text-brand-dark", children: summary.fileName }),
          " ",
          "(",
          formatBytes(summary.fileByteLength),
          ") ·",
          " ",
          /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-mono text-brand-dark", children: summary.validCount }),
          " ",
          "ready to import"
        ] })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(
        "button",
        {
          type: "button",
          disabled: importing,
          onClick: onPickDifferentFile,
          className: "min-h-9 rounded-lg px-2.5 text-xs font-semibold text-brand-blue hover:bg-white disabled:opacity-40",
          children: "Pick a different file"
        }
      )
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-4 sm:grid-cols-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "text-sm font-semibold text-brand-dark", children: [
        "Scope (project label)",
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "input",
          {
            value: scope,
            disabled: importing,
            onChange: (event) => onChangeScope(event.target.value),
            placeholder: "my-project",
            className: "mt-1.5 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal text-brand-dark outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "mt-1 block text-xs font-normal text-brand-dark/65", children: [
          "Groups references as",
          " ",
          /* @__PURE__ */ jsxRuntimeExports.jsxs("code", { className: "font-mono", children: [
            "guard-secret://native/",
            normalizedScope,
            "/…"
          ] })
        ] })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex items-start pt-1 sm:pt-7", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex cursor-pointer items-start gap-2.5 text-xs leading-5 text-brand-dark/80", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "input",
          {
            type: "checkbox",
            checked: overwrite,
            disabled: importing,
            onChange: (event) => onChangeOverwrite(event.target.checked),
            className: "mt-0.5 h-4 w-4 rounded border-brand-dark/30 text-brand-blue focus:ring-brand-blue"
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "block text-sm font-semibold text-brand-dark", children: "Overwrite existing keys" }),
          "Off by default so keys already in ",
          storeName,
          " are safely skipped unless you opt in."
        ] })
      ] }) })
    ] }),
    !scopeValid ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs text-red-700", role: "alert", children: "Scope must use letters, numbers, periods, underscores, or hyphens and be 63 bytes or fewer." }) : null,
    existingCollisionCount > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-brand-attention/30 bg-brand-attention-bg px-4 py-3 text-xs leading-5 text-brand-dark", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("strong", { className: "font-semibold", children: [
        existingCollisionCount,
        " selected key",
        existingCollisionCount === 1 ? "" : "s",
        " already exist in",
        " ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: normalizedScope }),
        "."
      ] }),
      " ",
      overwrite ? "Overwrite is on — those keychain entries will be replaced." : "Overwrite is off — those entries will be skipped safely."
    ] }) : null,
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center justify-between gap-2 pb-2", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-xs font-semibold text-brand-dark/75", children: [
          selectedRows.length,
          " of ",
          validRows.length,
          " valid key",
          validRows.length === 1 ? "" : "s",
          " selected · values hidden"
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex gap-2", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            "button",
            {
              type: "button",
              disabled: importing || validRows.length === 0,
              onClick: onSelectAll,
              className: "min-h-9 rounded-lg px-2.5 text-xs font-semibold text-brand-blue hover:bg-surface-1 disabled:opacity-40",
              children: "Select all"
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            "button",
            {
              type: "button",
              disabled: importing || selectedIds.size === 0,
              onClick: onClearSelection,
              className: "min-h-9 rounded-lg px-2.5 text-xs font-semibold text-brand-dark/65 hover:bg-surface-1 disabled:opacity-40",
              children: "Clear selection"
            }
          )
        ] })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "max-h-72 divide-y divide-brand-dark/10 overflow-y-auto rounded-xl border border-brand-dark/10", children: summary.rows.map((row) => /* @__PURE__ */ jsxRuntimeExports.jsx(
        EnvPreviewRow,
        {
          row,
          scope: normalizedScope,
          scopeValid,
          checked: selectedIds.has(row.id),
          existsInVault: scopeValid && row.status === "valid" && existingSet.has(
            buildNativeReference(normalizedScope, row.normalizedName)
          ),
          overwrite,
          disabled: importing,
          onToggle: () => onToggleRow(row.id)
        },
        row.id
      )) })
    ] }),
    importing ? /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "div",
      {
        role: "status",
        "aria-live": "polite",
        className: "space-y-2 rounded-xl bg-surface-1 p-4",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center justify-between text-xs font-semibold text-brand-dark", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
              "Sealing into ",
              storeName,
              "…"
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "font-mono tabular-nums", children: [
              progress.done,
              "/",
              progress.total
            ] })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "h-1.5 w-full overflow-hidden rounded-full bg-brand-dark/10", children: /* @__PURE__ */ jsxRuntimeExports.jsx(
            "div",
            {
              className: "h-full origin-left bg-brand-blue transition-transform duration-200 motion-reduce:transition-none",
              style: {
                transform: `scaleX(${progress.total ? Math.max(0.08, progress.done / progress.total) : 0.1})`
              }
            }
          ) })
        ]
      }
    ) : null,
    importError ? /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "div",
      {
        role: "alert",
        className: "flex items-start gap-3 rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-800",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            HiMiniExclamationTriangle,
            {
              className: "mt-0.5 h-5 w-5 shrink-0 text-red-700",
              "aria-hidden": "true"
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: importError })
        ]
      }
    ) : null,
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col-reverse gap-3 border-t border-brand-dark/10 pt-5 sm:flex-row sm:items-center sm:justify-between", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs text-brand-dark/65", children: "Values remain hidden and clear immediately when done." }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex justify-end gap-3", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "button",
          {
            type: "button",
            disabled: importing,
            onClick: onCancel,
            className: "min-h-11 rounded-lg px-4 py-2.5 text-sm font-semibold text-brand-dark/70 hover:bg-surface-1 disabled:opacity-40",
            children: "Cancel & clear memory"
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "button",
          {
            type: "button",
            disabled: importing || !scopeValid || selectedRows.length === 0,
            onClick: onImport,
            className: "inline-flex min-h-11 items-center gap-2 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-45",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniLockClosed, { className: "h-4 w-4", "aria-hidden": "true" }),
              "Seal ",
              selectedRows.length,
              " secret",
              selectedRows.length === 1 ? "" : "s"
            ]
          }
        )
      ] })
    ] })
  ] });
}
function EnvImportDialog({
  open,
  backend,
  existingReferences,
  onClose,
  onImported
}) {
  const [step, setStep] = reactExports.useState("select");
  const [scope, setScope] = reactExports.useState("default");
  const [overwrite, setOverwrite] = reactExports.useState(false);
  const [summary, setSummary] = reactExports.useState(null);
  const [selectedIds, setSelectedIds] = reactExports.useState(/* @__PURE__ */ new Set());
  const [parseError, setParseError] = reactExports.useState(null);
  const [importError, setImportError] = reactExports.useState(null);
  const [importing, setImporting] = reactExports.useState(false);
  const [progress, setProgress] = reactExports.useState({
    done: 0,
    total: 0
  });
  const [result, setResult] = reactExports.useState(null);
  const valuesRef = reactExports.useRef(null);
  const readEpochRef = reactExports.useRef(0);
  const openRef = reactExports.useRef(open);
  openRef.current = open;
  const dialogRef = reactExports.useRef(null);
  const doneButtonRef = reactExports.useRef(null);
  const wipeSecretMemory = () => {
    readEpochRef.current += 1;
    if (valuesRef.current) {
      valuesRef.current.clear();
      valuesRef.current = null;
    }
  };
  reactExports.useEffect(() => {
    if (!open) {
      wipeSecretMemory();
      return;
    }
    setStep("select");
    setScope("default");
    setOverwrite(false);
    setSummary(null);
    setSelectedIds(/* @__PURE__ */ new Set());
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
  reactExports.useEffect(() => {
    if (!open) return;
    const focusables = () => Array.from(
      dialogRef.current?.querySelectorAll(
        "button:not([disabled]), input:not([disabled]), summary"
      ) ?? []
    ).filter((el) => {
      const closedDetails = el.closest("details:not([open])");
      return !closedDetails || el.tagName === "SUMMARY";
    });
    if (step === "done") {
      doneButtonRef.current?.focus();
    } else {
      (focusables()[0] ?? dialogRef.current)?.focus();
    }
    const onKeyDown = (event) => {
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
  const existingSet = reactExports.useMemo(() => {
    const refs = /* @__PURE__ */ new Set();
    for (const item of existingReferences) refs.add(item.reference);
    return refs;
  }, [existingReferences]);
  const validRows = reactExports.useMemo(
    () => (summary?.rows ?? []).filter((row) => row.status === "valid"),
    [summary]
  );
  const selectedRows = reactExports.useMemo(
    () => validRows.filter((row) => selectedIds.has(row.id)),
    [validRows, selectedIds]
  );
  const existingCollisionCount = reactExports.useMemo(() => {
    if (!scopeValid) return 0;
    return selectedRows.filter(
      (row) => existingSet.has(buildNativeReference(normalizedScope, row.normalizedName))
    ).length;
  }, [existingSet, normalizedScope, scopeValid, selectedRows]);
  const handleFile = async (file) => {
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
          "No KEY=VALUE entries were found in this file. Choose a standard .env file."
        );
        return;
      }
      valuesRef.current = parsed.values;
      setSummary(parsed.summary);
      setSelectedIds(
        new Set(
          parsed.summary.rows.filter((row) => row.status === "valid").map((row) => row.id)
        )
      );
      setStep("review");
    } catch (error) {
      if (!openRef.current || epoch !== readEpochRef.current) return;
      wipeSecretMemory();
      setParseError(
        error instanceof Error ? error.message : "Guard could not read this file. Select a UTF-8 .env file and try again."
      );
    }
  };
  const toggleRow = (id) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  const handleImport = async () => {
    if (!scopeValid || selectedRows.length === 0 || !valuesRef.current) return;
    const entries = selectedRows.map((row) => {
      const value = valuesRef.current?.get(row.id);
      return value !== void 0 ? { name: row.normalizedName, field: "value", value } : null;
    }).filter((entry) => entry !== null);
    if (entries.length === 0) {
      setImportError(
        "The temporary in-memory values were cleared. Choose the .env file again to import."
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
        onProgress: (done, total) => setProgress({ done, total })
      });
      onImported(answer.references);
      if (answer.imported_count === 0 && answer.overwritten_count === 0 && answer.failed_count > 0) {
        const codes = Array.from(
          new Set(
            answer.results.map((item) => item.error_code).filter((code) => Boolean(code))
          )
        );
        const detail = codes.length ? ` (${codes.join(", ")})` : "";
        setImportError(
          `None of the ${answer.failed_count} selected secrets could be sealed${detail}. Fix the issue and retry before modifying your .env file.`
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
        error instanceof VaultApiError ? error.message : "Guard could not seal these entries into your OS keychain. Check that the local daemon is running and try again."
      );
    } finally {
      setImporting(false);
    }
  };
  const templateText = reactExports.useMemo(() => {
    if (!result) return "";
    const mappedEntries = result.results.filter(
      (item) => item.status === "imported" || item.status === "overwritten" || item.status === "skipped_existing"
    ).map((item) => ({ name: item.name, field: item.field }));
    return buildReferenceTemplate(result.scope, mappedEntries);
  }, [result]);
  if (!open) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsx(
    "div",
    {
      className: "fixed inset-0 z-50 flex items-end justify-center bg-brand-dark/60 p-3 backdrop-blur-sm sm:items-center sm:p-6",
      role: "presentation",
      onMouseDown: (event) => {
        if (event.target === event.currentTarget) handleClose();
      },
      children: /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "div",
        {
          ref: dialogRef,
          tabIndex: -1,
          role: "dialog",
          "aria-modal": "true",
          "aria-labelledby": "vault-env-import-title",
          className: "max-h-[min(820px,calc(100vh-24px))] w-full max-w-2xl overflow-y-auto rounded-2xl bg-white shadow-2xl outline-none",
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "border-b border-brand-dark/10 px-5 py-5 sm:px-7", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start justify-between gap-4", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs(
                    "h2",
                    {
                      id: "vault-env-import-title",
                      className: "text-2xl font-semibold tracking-tight text-brand-dark",
                      children: [
                        "Import a .env file into ",
                        storeName
                      ]
                    }
                  ),
                  /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1.5 text-sm leading-6 text-brand-dark/75", children: "Values are sealed locally over 127.0.0.1 and never shown, logged, or saved in your browser." })
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "button",
                  {
                    type: "button",
                    disabled: importing,
                    onClick: handleClose,
                    className: "min-h-11 min-w-11 rounded-lg p-2.5 text-brand-dark/50 hover:bg-surface-1 hover:text-brand-dark disabled:opacity-40",
                    "aria-label": "Close import dialog",
                    children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniXMark, { className: "h-5 w-5", "aria-hidden": "true" })
                  }
                )
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                "ol",
                {
                  className: "mt-5 grid grid-cols-3 gap-2 text-xs font-semibold text-brand-dark/50",
                  "aria-label": "Import steps",
                  children: [
                    ["select", "Choose .env"],
                    ["review", "Review keys"],
                    ["done", "Clean up"]
                  ].map(([id, label], index) => {
                    const active = step === id;
                    const completed = id === "select" && step !== "select" || id === "review" && step === "done";
                    return /* @__PURE__ */ jsxRuntimeExports.jsxs(
                      "li",
                      {
                        className: `border-t-2 pt-2 ${active ? "border-brand-blue text-brand-dark" : completed ? "border-emerald-600 text-emerald-700" : "border-brand-dark/15"}`,
                        children: [
                          /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "font-mono", children: [
                            "0",
                            index + 1
                          ] }),
                          " ",
                          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "ml-1 hidden sm:inline", children: label })
                        ]
                      },
                      id
                    );
                  })
                }
              )
            ] }),
            step === "select" ? /* @__PURE__ */ jsxRuntimeExports.jsx(
              EnvSelectStep,
              {
                normalizedScope,
                parseError,
                onSelectFile: (file) => void handleFile(file)
              }
            ) : step === "review" && summary ? /* @__PURE__ */ jsxRuntimeExports.jsx(
              EnvReviewStep,
              {
                summary,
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
                onChangeScope: setScope,
                onChangeOverwrite: setOverwrite,
                onToggleRow: toggleRow,
                onSelectAll: () => setSelectedIds(new Set(validRows.map((row) => row.id))),
                onClearSelection: () => setSelectedIds(/* @__PURE__ */ new Set()),
                onPickDifferentFile: () => {
                  wipeSecretMemory();
                  setSummary(null);
                  setStep("select");
                },
                onCancel: handleClose,
                onImport: () => void handleImport()
              }
            ) : result ? /* @__PURE__ */ jsxRuntimeExports.jsx(
              EnvDoneStep,
              {
                result,
                templateText,
                doneButtonRef,
                onDone: handleClose
              }
            ) : null
          ]
        }
      )
    }
  );
}
function ManualReferenceDialog({
  open,
  onClose,
  onRegistered
}) {
  const [scope, setScope] = reactExports.useState("default");
  const [name, setName] = reactExports.useState("");
  const [field, setField] = reactExports.useState("value");
  const [copied, setCopied] = reactExports.useState(false);
  const [copyError, setCopyError] = reactExports.useState(false);
  const [saved, setSaved] = reactExports.useState(false);
  const [saving, setSaving] = reactExports.useState(false);
  const [saveError, setSaveError] = reactExports.useState(null);
  const dialogRef = reactExports.useRef(null);
  const doneButtonRef = reactExports.useRef(null);
  const draft = reactExports.useMemo(
    () => ({
      scope: scope.trim() || "default",
      name: name.trim(),
      field: field.trim() || "value"
    }),
    [scope, name, field]
  );
  const validDraft = isValidVaultSegment(draft.scope) && isValidVaultSegment(draft.name, false) && isValidVaultSegment(draft.field, false);
  const reference = buildNativeReference(draft.scope, draft.name, draft.field);
  const command = `hol-guard secrets set '${reference}' --value-stdin --json`;
  reactExports.useEffect(() => {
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
  reactExports.useEffect(() => {
    setCopied(false);
    setCopyError(false);
  }, [command]);
  reactExports.useEffect(() => {
    if (!open) return;
    if (saved) {
      doneButtonRef.current?.focus();
    } else {
      dialogRef.current?.querySelector("input[autofocus], input:not([disabled])")?.focus();
    }
    const focusable = () => Array.from(
      dialogRef.current?.querySelectorAll(
        "button:not([disabled]), input:not([disabled])"
      ) ?? []
    );
    const onKeyDown = (event) => {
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
        source: "cli"
      });
      onRegistered(response.references);
      setSaved(true);
    } catch (error) {
      setSaveError(
        error instanceof VaultApiError ? error.message : "Guard could not register this reference in the local daemon index."
      );
    } finally {
      setSaving(false);
    }
  };
  if (!open) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsx(
    "div",
    {
      className: "fixed inset-0 z-50 flex items-end justify-center bg-brand-dark/60 p-3 backdrop-blur-sm sm:items-center sm:p-6",
      role: "presentation",
      onMouseDown: (event) => {
        if (event.target === event.currentTarget) onClose();
      },
      children: /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "div",
        {
          ref: dialogRef,
          role: "dialog",
          "aria-modal": "true",
          "aria-labelledby": "vault-dialog-title",
          className: "max-h-[min(760px,calc(100vh-24px))] w-full max-w-2xl overflow-y-auto rounded-2xl bg-white shadow-2xl",
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "border-b border-brand-dark/10 px-5 py-5 sm:px-7", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start justify-between gap-4", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "h2",
                    {
                      id: "vault-dialog-title",
                      className: "text-2xl font-semibold tracking-tight text-brand-dark",
                      children: "Add a secret via terminal"
                    }
                  ),
                  /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1.5 text-sm leading-6 text-brand-dark/75", children: "Create the label here, then let Guard prompt for the value in your terminal with hidden input." })
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "button",
                  {
                    type: "button",
                    onClick: onClose,
                    className: "min-h-11 min-w-11 rounded-lg p-2.5 text-brand-dark/50 hover:bg-surface-1 hover:text-brand-dark",
                    "aria-label": "Close dialog",
                    children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniXMark, { className: "h-5 w-5", "aria-hidden": "true" })
                  }
                )
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                "ol",
                {
                  className: "mt-5 grid grid-cols-3 gap-2 text-xs font-semibold text-brand-dark/50",
                  "aria-label": "Setup steps",
                  children: ["Name reference", "Save value", "Confirm"].map((step, index) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
                    "li",
                    {
                      className: `border-t-2 pt-2 ${index === 0 ? "border-brand-blue text-brand-dark" : saved && index === 2 ? "border-emerald-600 text-emerald-700" : "border-brand-dark/15"}`,
                      children: [
                        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "font-mono", children: [
                          "0",
                          index + 1
                        ] }),
                        " ",
                        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "ml-1 hidden sm:inline", children: step })
                      ]
                    },
                    step
                  ))
                }
              )
            ] }),
            saved ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-4 px-5 py-7 sm:px-7", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs(
                "div",
                {
                  className: "flex items-start gap-3 rounded-xl border border-emerald-200 bg-emerald-50 p-4",
                  role: "status",
                  children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      HiMiniCheckCircle,
                      {
                        className: "mt-0.5 h-6 w-6 shrink-0 text-emerald-700",
                        "aria-hidden": "true"
                      }
                    ),
                    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold text-emerald-950", children: "Reference saved" }),
                      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-sm leading-6 text-emerald-900", children: [
                        "Guard will use ",
                        /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: reference }),
                        " ",
                        "as the reviewed handle. The value stays in the native store."
                      ] })
                    ] })
                  ]
                }
              ),
              /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex justify-end", children: /* @__PURE__ */ jsxRuntimeExports.jsx(
                "button",
                {
                  ref: doneButtonRef,
                  type: "button",
                  onClick: onClose,
                  className: "min-h-11 rounded-lg bg-brand-dark px-5 py-2.5 text-sm font-semibold text-white hover:bg-brand-blue",
                  children: "Done"
                }
              ) })
            ] }) : /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-6 px-5 py-6 sm:px-7", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-4 sm:grid-cols-2", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "text-sm font-semibold text-brand-dark", children: [
                  "Reference name",
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "input",
                    {
                      autoFocus: true,
                      value: name,
                      onChange: (event) => setName(event.target.value),
                      placeholder: "github-token",
                      className: "mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                    }
                  )
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "text-sm font-semibold text-brand-dark", children: [
                  "Scope",
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "input",
                    {
                      value: scope,
                      onChange: (event) => setScope(event.target.value),
                      placeholder: "my-project",
                      className: "mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                    }
                  )
                ] })
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "block text-sm font-semibold text-brand-dark", children: [
                "Field",
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "input",
                  {
                    value: field,
                    onChange: (event) => setField(event.target.value),
                    placeholder: "value",
                    className: "mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                  }
                )
              ] }),
              draft.name && !validDraft ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "-mt-3 text-xs leading-5 text-red-700", role: "alert", children: "Use letters, numbers, periods, underscores, or hyphens. Each segment must be 63 bytes or fewer. Name and field cannot be “latest”." }) : null,
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-brand-dark/10 bg-surface-1 p-4 sm:p-5", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start gap-3", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    HiMiniCommandLine,
                    {
                      className: "mt-0.5 h-5 w-5 shrink-0 text-brand-blue",
                      "aria-hidden": "true"
                    }
                  ),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm font-semibold text-brand-dark", children: "Run the native setup command" }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs leading-5 text-brand-dark/75", children: "Guard prompts for the value without echoing it. Nothing secret is copied into this page." })
                  ] })
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "mt-4 block overflow-x-auto rounded-lg border border-brand-dark/10 bg-white p-3 font-mono text-[11px] leading-5 text-brand-dark", children: command }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-3 flex flex-wrap items-center gap-3", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs(
                    "button",
                    {
                      type: "button",
                      disabled: !validDraft,
                      onClick: async () => {
                        setCopyError(false);
                        try {
                          if (!navigator.clipboard) throw new Error("unavailable");
                          await navigator.clipboard.writeText(command);
                          setCopied(true);
                        } catch {
                          setCopyError(true);
                        }
                      },
                      className: "inline-flex min-h-11 items-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-3 py-2 text-sm font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-50",
                      children: [
                        /* @__PURE__ */ jsxRuntimeExports.jsx(
                          HiMiniClipboardDocument,
                          {
                            className: "h-4 w-4",
                            "aria-hidden": "true"
                          }
                        ),
                        copied ? "Copied" : "Copy command"
                      ]
                    }
                  ),
                  copyError ? /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs text-red-700", role: "alert", children: "Copy unavailable. Select the command manually." }) : null
                ] })
              ] }),
              saveError ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-red-700", role: "alert", children: saveError }) : null,
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col-reverse gap-3 border-t border-brand-dark/10 pt-5 sm:flex-row sm:items-center sm:justify-between", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-xs text-brand-dark/65", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    HiMiniInformationCircle,
                    {
                      className: "mr-1 inline h-4 w-4",
                      "aria-hidden": "true"
                    }
                  ),
                  "Save the value in your terminal, then confirm here."
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex justify-end gap-3", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "button",
                    {
                      type: "button",
                      onClick: onClose,
                      className: "min-h-11 rounded-lg px-4 py-2.5 text-sm font-semibold text-brand-dark/70 hover:bg-surface-1",
                      children: "Cancel"
                    }
                  ),
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "button",
                    {
                      type: "button",
                      onClick: () => void handleConfirm(),
                      disabled: !validDraft || saving,
                      className: "min-h-11 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-50",
                      children: saving ? "Registering…" : "I saved the value"
                    }
                  )
                ] })
              ] })
            ] })
          ]
        }
      )
    }
  );
}
const formatDate = (value) => {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? "Recently added" : new Intl.DateTimeFormat(void 0, {
    month: "short",
    day: "numeric",
    year: "numeric"
  }).format(date);
};
function VaultReferencesSection({
  references,
  backend,
  loading,
  loadError,
  actionError,
  verifyStates,
  deletingId,
  onRefresh,
  onOpenImport,
  onOpenManual,
  onVerify,
  onDelete
}) {
  const [query, setQuery] = reactExports.useState("");
  const [scopeFilter, setScopeFilter] = reactExports.useState("all");
  const [copiedId, setCopiedId] = reactExports.useState(null);
  const [confirmDeleteId, setConfirmDeleteId] = reactExports.useState(null);
  const storeName = backendDisplayName(backend);
  const scopes = reactExports.useMemo(
    () => Array.from(new Set(references.map((item) => item.scope))).sort(),
    [references]
  );
  const filteredReferences = reactExports.useMemo(() => {
    const needle = query.trim().toLowerCase();
    return references.filter((item) => {
      if (scopeFilter !== "all" && item.scope !== scopeFilter) return false;
      if (!needle) return true;
      return [item.name, item.scope, item.field, item.reference].some(
        (value) => value.toLowerCase().includes(needle)
      );
    });
  }, [query, references, scopeFilter]);
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    "section",
    {
      "aria-labelledby": "vault-references-title",
      className: "overflow-hidden rounded-2xl border border-brand-dark/10 bg-white",
      children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-4 border-b border-brand-dark/10 p-5 sm:flex-row sm:items-end sm:justify-between sm:p-7", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              "h2",
              {
                id: "vault-references-title",
                className: "text-2xl font-semibold tracking-tight text-brand-dark",
                children: "Saved secret references"
              }
            ),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-2 max-w-[68ch] text-sm leading-6 text-brand-dark/75", children: [
              "Each name points to an AES-256-GCM envelope in ",
              storeName,
              ". The values themselves never return to this dashboard."
            ] })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-2.5", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { children: references.length ? `${references.length} saved` : "Empty" }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs(
              "button",
              {
                type: "button",
                onClick: onRefresh,
                disabled: loading,
                className: "inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-50",
                children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    HiMiniArrowPath,
                    {
                      className: `h-4 w-4 ${loading ? "animate-spin" : ""}`,
                      "aria-hidden": "true"
                    }
                  ),
                  "Refresh"
                ]
              }
            )
          ] })
        ] }),
        loadError ? /* @__PURE__ */ jsxRuntimeExports.jsx(
          "div",
          {
            role: "alert",
            className: "border-b border-brand-dark/10 bg-surface-1 px-5 py-3.5 text-sm text-brand-dark sm:px-7",
            children: loadError
          }
        ) : null,
        actionError ? /* @__PURE__ */ jsxRuntimeExports.jsx(
          "div",
          {
            role: "alert",
            className: "border-b border-red-200 bg-red-50 px-5 py-3.5 text-sm text-red-800 sm:px-7",
            children: actionError
          }
        ) : null,
        references.length ? /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-3 border-b border-brand-dark/10 bg-surface-1/60 p-4 sm:flex-row sm:items-center sm:justify-between sm:px-7", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "relative block w-full max-w-md", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                HiMiniMagnifyingGlass,
                {
                  className: "pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-brand-dark/45",
                  "aria-hidden": "true"
                }
              ),
              /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "sr-only", children: "Filter references" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                "input",
                {
                  value: query,
                  onChange: (event) => setQuery(event.target.value),
                  placeholder: "Filter by name, scope, or reference",
                  className: "min-h-11 w-full rounded-lg border border-brand-dark/15 bg-white pl-9 pr-3 text-sm text-brand-dark outline-none placeholder:text-brand-dark/45 focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                }
              )
            ] }),
            scopes.length > 1 ? /* @__PURE__ */ jsxRuntimeExports.jsxs(
              "div",
              {
                className: "flex flex-wrap gap-1.5",
                role: "group",
                "aria-label": "Filter by scope",
                children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "button",
                    {
                      type: "button",
                      onClick: () => setScopeFilter("all"),
                      className: `min-h-9 rounded-full px-3 text-xs font-semibold ${scopeFilter === "all" ? "bg-brand-blue text-white" : "bg-white text-brand-dark/75 ring-1 ring-brand-dark/15 hover:bg-surface-2"}`,
                      children: "All scopes"
                    }
                  ),
                  scopes.map((scopeName) => /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "button",
                    {
                      type: "button",
                      onClick: () => setScopeFilter(scopeName),
                      className: `min-h-9 rounded-full px-3 font-mono text-xs font-semibold ${scopeFilter === scopeName ? "bg-brand-blue text-white" : "bg-white text-brand-dark/75 ring-1 ring-brand-dark/15 hover:bg-surface-2"}`,
                      children: scopeName
                    },
                    scopeName
                  ))
                ]
              }
            ) : null
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "divide-y divide-brand-dark/10", children: filteredReferences.length ? filteredReferences.map((item) => {
            const verifyState = verifyStates[item.id];
            const confirmingDelete = confirmDeleteId === item.id;
            return /* @__PURE__ */ jsxRuntimeExports.jsxs(
              "div",
              {
                className: "flex flex-col gap-3 px-5 py-4 sm:px-7 lg:flex-row lg:items-center",
                children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-surface-1 text-brand-blue", children: /* @__PURE__ */ jsxRuntimeExports.jsx(
                    HiMiniLockClosed,
                    {
                      className: "h-5 w-5",
                      "aria-hidden": "true"
                    }
                  ) }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 flex-1", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-2", children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "truncate font-mono text-sm font-semibold text-brand-dark", children: item.name }),
                      /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: "default", children: item.source === "env-import" ? "Imported from .env" : "Terminal setup" }),
                      verifyState === "available" ? /* @__PURE__ */ jsxRuntimeExports.jsxs(Badge, { tone: "success", children: [
                        "Verified in ",
                        storeName
                      ] }) : verifyState === "missing" ? /* @__PURE__ */ jsxRuntimeExports.jsxs(Badge, { tone: "warning", children: [
                        "Missing in ",
                        storeName
                      ] }) : verifyState === "unavailable" ? /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: "destructive", children: "Keychain unavailable" }) : null
                    ] }),
                    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 truncate text-xs text-brand-dark/65", children: [
                      item.scope,
                      " · ",
                      item.field,
                      " · updated",
                      " ",
                      formatDate(item.updated_at)
                    ] }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "mt-1.5 block max-w-full truncate rounded-md bg-surface-1 px-2 py-1 font-mono text-[11px] text-brand-dark/75", children: item.reference })
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-2", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsxs(
                      "button",
                      {
                        type: "button",
                        onClick: async () => {
                          try {
                            await navigator.clipboard?.writeText(
                              item.reference
                            );
                            setCopiedId(item.id);
                            setTimeout(
                              () => setCopiedId(
                                (current) => current === item.id ? null : current
                              ),
                              2e3
                            );
                          } catch {
                            setCopiedId(null);
                          }
                        },
                        className: "inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1",
                        children: [
                          /* @__PURE__ */ jsxRuntimeExports.jsx(
                            HiMiniClipboardDocument,
                            {
                              className: "h-4 w-4",
                              "aria-hidden": "true"
                            }
                          ),
                          copiedId === item.id ? "Copied" : "Copy ref"
                        ]
                      }
                    ),
                    /* @__PURE__ */ jsxRuntimeExports.jsxs(
                      "button",
                      {
                        type: "button",
                        disabled: verifyState === "checking",
                        onClick: () => onVerify(item),
                        className: "inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-50",
                        children: [
                          /* @__PURE__ */ jsxRuntimeExports.jsx(
                            HiMiniShieldCheck,
                            {
                              className: "h-4 w-4 text-brand-blue",
                              "aria-hidden": "true"
                            }
                          ),
                          verifyState === "checking" ? "Checking…" : "Verify"
                        ]
                      }
                    ),
                    confirmingDelete ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-1.5", children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsx(
                        "button",
                        {
                          type: "button",
                          disabled: deletingId === item.id,
                          onClick: () => {
                            setConfirmDeleteId(null);
                            onDelete(item);
                          },
                          className: "inline-flex min-h-10 items-center gap-1.5 rounded-lg bg-red-700 px-3 text-xs font-semibold text-white hover:bg-red-800 disabled:opacity-50",
                          children: deletingId === item.id ? "Deleting…" : "Confirm delete"
                        }
                      ),
                      /* @__PURE__ */ jsxRuntimeExports.jsx(
                        "button",
                        {
                          type: "button",
                          disabled: deletingId === item.id,
                          onClick: () => setConfirmDeleteId(null),
                          className: "inline-flex min-h-10 items-center rounded-lg px-2.5 text-xs font-semibold text-brand-dark/70 hover:bg-surface-1",
                          children: "Cancel"
                        }
                      )
                    ] }) : /* @__PURE__ */ jsxRuntimeExports.jsxs(
                      "button",
                      {
                        type: "button",
                        onClick: () => setConfirmDeleteId(item.id),
                        className: "inline-flex min-h-10 items-center gap-1.5 rounded-lg px-3 text-xs font-semibold text-brand-dark/65 hover:bg-red-50 hover:text-red-700",
                        "aria-label": `Remove ${item.name}`,
                        children: [
                          /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniTrash, { className: "h-4 w-4", "aria-hidden": "true" }),
                          "Delete"
                        ]
                      }
                    )
                  ] })
                ]
              },
              item.id
            );
          }) : /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "px-5 py-10 text-center text-sm text-brand-dark/65", children: [
            "No references match “",
            query,
            "”."
          ] }) })
        ] }) : /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-5 p-5 sm:grid-cols-[auto_1fr] sm:items-center sm:p-8", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex h-16 w-16 items-center justify-center rounded-2xl border border-dashed border-brand-dark/25 bg-surface-1 text-brand-blue", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniKey, { className: "h-8 w-8", "aria-hidden": "true" }) }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "text-lg font-semibold text-brand-dark", children: "No keys in Vault yet." }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 max-w-[68ch] text-sm leading-6 text-brand-dark/75", children: [
              "Import a project ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
              " file to seal its keys into ",
              storeName,
              " in seconds, or add a single token from your terminal."
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-4 flex flex-wrap gap-2.5", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs(
                "button",
                {
                  type: "button",
                  onClick: onOpenImport,
                  className: "inline-flex min-h-11 items-center gap-2 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark",
                  children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowUpTray, { className: "h-4 w-4", "aria-hidden": "true" }),
                    "Import .env file"
                  ]
                }
              ),
              /* @__PURE__ */ jsxRuntimeExports.jsxs(
                "button",
                {
                  type: "button",
                  onClick: onOpenManual,
                  className: "inline-flex min-h-11 items-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-surface-1",
                  children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniPlus, { className: "h-4 w-4", "aria-hidden": "true" }),
                    "Add via terminal"
                  ]
                }
              )
            ] })
          ] })
        ] })
      ]
    }
  );
}
const CLAIMS = [
  {
    number: 1,
    title: "Your browser only previews key names",
    detail: "When you choose a .env file, Guard parses key names and byte lengths locally in ephemeral memory. Secret values are never rendered in the DOM, never written to localStorage, and wiped the moment import finishes or you cancel."
  },
  {
    number: 2,
    title: "Loopback-only handoff to the Rust resident",
    detail: "Selected entries cross only 127.0.0.1 over your authenticated local dashboard session in bounded chunks under 48 KB. Hosted origins such as hol.org are hard-blocked, responses carry Cache-Control: no-store, and Rust zeroizes every value in RAM."
  },
  {
    number: 3,
    title: "Sealed inside your OS keychain, never plaintext",
    detail: "Each value is encrypted in an AES-256-GCM authenticated envelope bound to its reference digest, written to your operating system's secure store, and verified on read-back. If the keychain is locked or unavailable, import fails closed."
  }
];
function SecurityBoundaryFigure({
  backend,
  backendAvailable
}) {
  const storeName = backendDisplayName(backend);
  const storeLive = backendAvailable === true;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    "section",
    {
      "aria-labelledby": "vault-security-boundary-title",
      className: "rounded-2xl border border-brand-dark/10 bg-white p-5 sm:p-7",
      children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "h2",
          {
            id: "vault-security-boundary-title",
            className: "max-w-2xl text-balance text-2xl font-semibold tracking-tight text-brand-dark",
            children: "How .env import keeps every secret off disk, out of agents, and on your device."
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-2 max-w-[68ch] text-sm leading-6 text-brand-dark/75", children: [
          "Only the local Guard resident touches plaintext bytes, and only long enough to seal them into ",
          storeName,
          ". Everything else sees",
          " ",
          /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono text-xs text-brand-dark", children: "guard-secret://" }),
          " ",
          "names."
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "figure",
          {
            "aria-labelledby": "vault-boundary-caption",
            className: "mt-6 space-y-4",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "relative rounded-2xl border border-brand-dark/25 bg-white p-4 pt-6 sm:p-6 sm:pt-7", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "absolute -top-2.5 left-4 bg-white px-2 text-xs font-semibold text-brand-dark", children: "Your device · 127.0.0.1 loopback only" }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-3 md:grid-cols-[1fr_auto_1fr_auto_1fr] md:items-center", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-brand-dark/10 bg-surface-1 p-3.5", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center justify-between gap-2", children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex items-center gap-2 text-sm font-semibold text-brand-dark", children: [
                        /* @__PURE__ */ jsxRuntimeExports.jsx(
                          HiMiniDocumentText,
                          {
                            className: "h-4 w-4 text-brand-dark/75",
                            "aria-hidden": "true"
                          }
                        ),
                        "Local .env picker"
                      ] }),
                      /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-brand-dark text-[11px] font-semibold text-white", children: [
                        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "sr-only", children: "Claim " }),
                        "1"
                      ] })
                    ] }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1.5 text-xs leading-5 text-brand-dark/75", children: "Reads key names only in RAM. Values stay hidden and wipe on finish." })
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "hidden items-center md:flex", "aria-hidden": "true", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "h-0.5 w-6 bg-brand-blue" }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "h-0 w-0 border-y-[5px] border-l-[8px] border-y-transparent border-l-brand-blue" })
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-brand-blue/50 bg-brand-blue/[0.04] p-3.5", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center justify-between gap-2", children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex items-center gap-2 text-sm font-semibold text-brand-dark", children: [
                        /* @__PURE__ */ jsxRuntimeExports.jsx(
                          HiMiniShieldCheck,
                          {
                            className: "h-4 w-4 text-brand-blue",
                            "aria-hidden": "true"
                          }
                        ),
                        "Guard resident"
                      ] }),
                      /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-brand-dark text-[11px] font-semibold text-white", children: [
                        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "sr-only", children: "Claim " }),
                        "2"
                      ] })
                    ] }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1.5 text-xs leading-5 text-brand-dark/75", children: "Loopback-only Rust edge. Seals AES-256-GCM and zeroizes RAM." })
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "hidden items-center md:flex", "aria-hidden": "true", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "h-0.5 w-6 bg-brand-blue" }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "h-0 w-0 border-y-[5px] border-l-[8px] border-y-transparent border-l-brand-blue" })
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-brand-dark/10 bg-surface-1 p-3.5", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center justify-between gap-2", children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex items-center gap-2 text-sm font-semibold text-brand-dark", children: [
                        /* @__PURE__ */ jsxRuntimeExports.jsx(
                          HiMiniLockClosed,
                          {
                            className: "h-4 w-4 text-brand-dark/75",
                            "aria-hidden": "true"
                          }
                        ),
                        storeName
                      ] }),
                      /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-brand-dark text-[11px] font-semibold text-white", children: [
                        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "sr-only", children: "Claim " }),
                        "3"
                      ] })
                    ] }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1.5 text-xs leading-5 text-brand-dark/75", children: storeLive ? "Reachable on this machine; writes verify on read-back. No plaintext fallback." : backendAvailable === false ? "Unavailable — import fails closed until unlocked." : "OS-protected credential store. Fails closed if unavailable." })
                  ] })
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-5 grid gap-3 border-t border-dashed border-brand-dark/25 pt-4 sm:grid-cols-2", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-dashed border-brand-dark/25 bg-white px-3.5 py-3", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "inline-flex items-center gap-1.5 text-xs font-semibold text-brand-dark", children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsx(
                        HiMiniXMark,
                        {
                          className: "h-4 w-4 text-brand-dark/50",
                          "aria-hidden": "true"
                        }
                      ),
                      "Coding agents, transcripts, and receipts"
                    ] }),
                    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-xs leading-5 text-brand-dark/70", children: [
                      "Never receive secret bytes — only opaque",
                      " ",
                      /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "guard-secret://" }),
                      " handles and SHA-256 digests."
                    ] })
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-dashed border-brand-dark/25 bg-white px-3.5 py-3", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "inline-flex items-center gap-1.5 text-xs font-semibold text-brand-dark", children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsx(
                        HiMiniXMark,
                        {
                          className: "h-4 w-4 text-brand-dark/50",
                          "aria-hidden": "true"
                        }
                      ),
                      "Browser storage, telemetry, and hol.org"
                    ] }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs leading-5 text-brand-dark/70", children: "Hosted origins are hard-blocked at the daemon edge. Zero values touch localStorage or outbound networks." })
                  ] })
                ] })
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs(
                "figcaption",
                {
                  id: "vault-boundary-caption",
                  className: "max-w-[68ch] text-xs leading-5 text-brand-dark/75",
                  children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-semibold text-brand-dark", children: "Fig. 1" }),
                    " Trust boundary for local .env import into ",
                    storeName,
                    ".",
                    " ",
                    storeLive ? `${storeName} is ready on this machine.` : backendAvailable === false ? "The local OS store is currently unavailable; Guard will refuse writes rather than downgrade to plaintext." : "Live store status is checked whenever you open Vault on your local daemon."
                  ]
                }
              )
            ]
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsx("ol", { className: "mt-6 divide-y divide-brand-dark/10 border-t border-brand-dark/10", children: CLAIMS.map((claim) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "li",
          {
            className: "grid gap-2 py-4 sm:grid-cols-[auto_1fr] sm:items-start sm:gap-4",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex h-5 w-5 items-center justify-center rounded-full bg-brand-dark text-[11px] font-semibold text-white", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "sr-only", children: "Claim " }),
                claim.number
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm font-semibold text-brand-dark", children: claim.title }),
                /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 max-w-[68ch] text-sm leading-6 text-brand-dark/75", children: claim.detail })
              ] })
            ]
          },
          claim.number
        )) }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-4 flex items-start gap-3 rounded-xl bg-surface-1 px-4 py-3.5 text-xs leading-5 text-brand-dark/75", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            HiMiniCheckCircle,
            {
              className: "mt-0.5 h-4 w-4 shrink-0 text-brand-blue",
              "aria-hidden": "true"
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-semibold text-brand-dark", children: "Honest boundary:" }),
            " ",
            "Vault keeps keys out of your project files, prompts, and agent logs. After importing, remove plaintext values from your",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono text-brand-dark", children: ".env" }),
            " file so agents working in that folder cannot read the old copy."
          ] })
        ] })
      ]
    }
  );
}
function VaultWorkspace({ onNavigate }) {
  const [references, setReferences] = reactExports.useState([]);
  const [backend, setBackend] = reactExports.useState("unavailable");
  const [backendAvailable, setBackendAvailable] = reactExports.useState(
    null
  );
  const [loading, setLoading] = reactExports.useState(false);
  const [loadError, setLoadError] = reactExports.useState(null);
  const [actionError, setActionError] = reactExports.useState(null);
  const [importOpen, setImportOpen] = reactExports.useState(false);
  const [manualOpen, setManualOpen] = reactExports.useState(false);
  const [verifyStates, setVerifyStates] = reactExports.useState({});
  const [deletingId, setDeletingId] = reactExports.useState(null);
  const importTriggerRef = reactExports.useRef(null);
  const openerRef = reactExports.useRef(null);
  const refresh = reactExports.useCallback(async (signal) => {
    setLoading(true);
    setLoadError(null);
    try {
      const data = await fetchVaultReferences(signal);
      setReferences(data.references);
      setBackend(data.backend);
      setBackendAvailable(data.backend_available);
    } catch (error) {
      if (signal?.aborted) return;
      setBackendAvailable(null);
      setLoadError(
        error instanceof VaultApiError ? error.message : "Vault status is unavailable. Check that your local Guard daemon is running."
      );
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);
  reactExports.useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal);
    return () => controller.abort();
  }, [refresh]);
  const openImport = () => {
    openerRef.current = document.activeElement;
    setImportOpen(true);
  };
  const openManual = () => {
    openerRef.current = document.activeElement;
    setManualOpen(true);
  };
  const restoreFocus = () => {
    const opener = openerRef.current;
    if (opener?.isConnected) {
      opener.focus();
    } else {
      importTriggerRef.current?.focus();
    }
  };
  const handleVerify = async (item) => {
    setActionError(null);
    setVerifyStates((prev) => ({ ...prev, [item.id]: "checking" }));
    try {
      const answer = await verifyVaultReference(item.reference);
      setVerifyStates((prev) => ({ ...prev, [item.id]: answer.state }));
    } catch (error) {
      setVerifyStates((prev) => ({ ...prev, [item.id]: "unavailable" }));
      setActionError(
        error instanceof VaultApiError ? error.message : "Guard could not verify this entry in your OS keychain."
      );
    }
  };
  const handleDelete = async (item) => {
    setActionError(null);
    setDeletingId(item.id);
    try {
      const answer = await deleteVaultReference(item.reference);
      setReferences(answer.references);
      setVerifyStates((prev) => {
        const next = { ...prev };
        delete next[item.id];
        return next;
      });
    } catch (error) {
      setActionError(
        error instanceof VaultApiError ? error.message : "Guard could not remove this secret from your OS keychain."
      );
    } finally {
      setDeletingId(null);
    }
  };
  const storeName = backendDisplayName(backend);
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 space-y-8 pb-12", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      WorkspacePageHeader,
      {
        title: "Vault",
        description: "Import .env files or individual API keys into your computer's keychain so agents work with a guard-secret:// name instead of the key itself.",
        actions: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap gap-2.5", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs(
            ActionButton,
            {
              ref: importTriggerRef,
              type: "button",
              onClick: openImport,
              children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowUpTray, { className: "h-4 w-4", "aria-hidden": "true" }),
                "Import .env file"
              ]
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsxs(
            "button",
            {
              type: "button",
              onClick: openManual,
              className: "inline-flex min-h-11 items-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-surface-1 focus:outline-none focus:ring-2 focus:ring-brand-blue/40 focus:ring-offset-2",
              children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniPlus, { className: "h-4 w-4", "aria-hidden": "true" }),
                "Add via terminal"
              ]
            }
          )
        ] })
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      BrandHero,
      {
        tone: references.length > 0 ? "clear" : "setup",
        liveLabel: backendAvailable === true ? `${storeName} ready` : "Local secure store",
        compact: true,
        markOnSmall: "inline",
        ariaLabel: "Vault setup",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(BrandHeroBadge, { tone: references.length > 0 ? "clear" : "setup", children: "Native vault · private by default" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "max-w-2xl text-balance text-3xl font-semibold tracking-tight sm:text-4xl", children: "Keep API keys where your agents can't read them." }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "max-w-2xl text-sm leading-6 text-white/80 sm:text-base", children: [
            "Coding agents can open ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
            " files, read pasted chat messages, and see command arguments. Import your",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
            " file into ",
            storeName,
            " in one guided local step so every key stays sealed on your device."
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap gap-3", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs(
              "button",
              {
                type: "button",
                onClick: openImport,
                className: "inline-flex min-h-11 items-center gap-2 rounded-lg bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-white/90 focus:outline-none focus:ring-2 focus:ring-white/70",
                children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowUpTray, { className: "h-4 w-4", "aria-hidden": "true" }),
                  "Import .env file"
                ]
              }
            ),
            /* @__PURE__ */ jsxRuntimeExports.jsxs(
              "button",
              {
                type: "button",
                onClick: openManual,
                className: "inline-flex min-h-11 items-center gap-2 rounded-lg border border-white/25 px-4 py-2.5 text-sm font-semibold text-white hover:bg-white/10",
                children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniKey, { className: "h-4 w-4", "aria-hidden": "true" }),
                  "Add single secret"
                ]
              }
            )
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            BrandHeroFacts,
            {
              facts: [
                `${references.length} saved reference${references.length === 1 ? "" : "s"}`,
                `Stored in ${storeName}`,
                "Values never shown on this page"
              ]
            }
          )
        ]
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      VaultReferencesSection,
      {
        references,
        backend,
        loading,
        loadError,
        actionError,
        verifyStates,
        deletingId,
        onRefresh: () => void refresh(),
        onOpenImport: openImport,
        onOpenManual: openManual,
        onVerify: (item) => void handleVerify(item),
        onDelete: (item) => void handleDelete(item)
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      SecurityBoundaryFigure,
      {
        backend,
        backendAvailable
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "section",
      {
        "aria-labelledby": "vault-why-title",
        className: "rounded-2xl border border-brand-dark/10 bg-white p-5 sm:p-7",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            "h2",
            {
              id: "vault-why-title",
              className: "max-w-2xl text-balance text-2xl font-semibold tracking-tight text-brand-dark",
              children: "Why set it up: a key an agent can read is a key it can leak."
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 max-w-[68ch] text-sm leading-6 text-brand-dark/75", children: "Agents copy what they read into logs, commits, and tool calls. The safest key is one that never enters their context." }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-6 grid gap-6 border-t border-brand-dark/10 pt-6 md:grid-cols-2 md:gap-10", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "text-sm font-semibold text-brand-dark", children: "Without Vault" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-3 space-y-3", children: [
                "Keys sit in .env files that any agent in the project can open.",
                "A key pasted into chat stays in the transcript.",
                "Keys passed as command arguments show up in shell history and process lists."
              ].map((text) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
                "li",
                {
                  className: "flex gap-3 text-sm leading-6 text-brand-dark/75",
                  children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      HiMiniXMark,
                      {
                        className: "mt-1 h-4 w-4 shrink-0 text-brand-dark/45",
                        "aria-hidden": "true"
                      }
                    ),
                    text
                  ]
                },
                text
              )) })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "text-sm font-semibold text-brand-dark", children: "With Vault" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-3 space-y-3", children: [
                "Keys live in macOS Keychain, Windows Credential Manager, or Linux Secret Service inside an AES-256-GCM envelope.",
                "Import a .env file locally over 127.0.0.1 — or pipe single values from your terminal — with zero values shown or persisted in the browser.",
                "Projects and agents refer to keys by their guard-secret:// name, which never contains the value."
              ].map((text) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
                "li",
                {
                  className: "flex gap-3 text-sm leading-6 text-brand-dark/75",
                  children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      HiMiniCheckCircle,
                      {
                        className: "mt-1 h-4 w-4 shrink-0 text-brand-blue",
                        "aria-hidden": "true"
                      }
                    ),
                    text
                  ]
                },
                text
              )) })
            ] })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-6 flex items-start gap-3 rounded-xl bg-surface-1 p-4 text-sm leading-6 text-brand-dark/80", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              HiMiniInformationCircle,
              {
                className: "mt-0.5 h-5 w-5 shrink-0 text-brand-attention",
                "aria-hidden": "true"
              }
            ),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-semibold text-brand-dark", children: "Available now:" }),
              " ",
              "importing ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
              " files locally, saving, verifying, replacing, and deleting keys in your OS keychain.",
              " ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-semibold text-brand-dark", children: "Coming next:" }),
              " ",
              "running a command with a saved key filled in after you approve it, so the agent gets the result but never the key."
            ] })
          ] })
        ]
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "section",
      {
        "aria-labelledby": "vault-providers-title",
        className: "overflow-hidden rounded-2xl border border-brand-dark/10 bg-white",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-4 border-b border-brand-dark/10 p-5 sm:flex-row sm:items-end sm:justify-between sm:p-7", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                "h2",
                {
                  id: "vault-providers-title",
                  className: "text-2xl font-semibold tracking-tight text-brand-dark",
                  children: "Provider connections"
                }
              ),
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 max-w-[68ch] text-sm leading-6 text-brand-dark/75", children: "External provider connections are not available yet. When they ship, they will stay off until a local administrator enables a reviewed connection." })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs(
              "button",
              {
                type: "button",
                onClick: () => onNavigate("/extensions/integrations"),
                className: "inline-flex min-h-11 shrink-0 items-center justify-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-surface-1 focus:outline-none focus:ring-2 focus:ring-brand-blue/30",
                children: [
                  "Browse provider integrations",
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    HiMiniArrowTopRightOnSquare,
                    {
                      className: "h-4 w-4 opacity-60",
                      "aria-hidden": "true"
                    }
                  )
                ]
              }
            )
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "divide-y divide-brand-dark/10 md:grid md:grid-cols-2 md:divide-x md:divide-y-0", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("article", { className: "p-5 sm:p-7", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start justify-between gap-4", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "flex h-10 w-10 items-center justify-center rounded-lg bg-surface-1 text-brand-blue", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCloud, { className: "h-5 w-5", "aria-hidden": "true" }) }),
                /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: "warning", children: "Not yet available" })
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "mt-4 text-base font-semibold text-brand-dark", children: "External vault providers" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1.5 text-sm leading-6 text-brand-dark/75", children: "Browse provider contributions and review their declared scope, connection model, and bounded read capability." }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs(
                "button",
                {
                  type: "button",
                  onClick: () => onNavigate("/extensions/integrations"),
                  className: "mt-4 inline-flex min-h-10 items-center gap-2 rounded-lg px-2 text-sm font-semibold text-brand-blue hover:bg-surface-1 hover:text-brand-dark",
                  children: [
                    "Open provider catalog",
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      HiMiniArrowTopRightOnSquare,
                      {
                        className: "h-4 w-4 opacity-60",
                        "aria-hidden": "true"
                      }
                    )
                  ]
                }
              )
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("article", { className: "p-5 sm:p-7", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start justify-between gap-4", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "flex h-10 w-10 items-center justify-center rounded-lg bg-surface-1 text-brand-blue", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniShieldCheck, { className: "h-5 w-5", "aria-hidden": "true" }) }),
                /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { children: "Contribution guide" })
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "mt-4 text-base font-semibold text-brand-dark", children: "Build an integration" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1.5 text-sm leading-6 text-brand-dark/75", children: "Provider authors can ship a typed manifest, synthetic conformance fixture, and setup guide without handling agent prompts." }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-4 text-xs font-semibold text-brand-dark/55", children: "Disabled by default · resident delivery only" })
            ] })
          ] })
        ]
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      EnvImportDialog,
      {
        open: importOpen,
        backend,
        existingReferences: references,
        onClose: () => {
          setImportOpen(false);
          restoreFocus();
        },
        onImported: (next) => setReferences(next)
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      ManualReferenceDialog,
      {
        open: manualOpen,
        onClose: () => {
          setManualOpen(false);
          restoreFocus();
        },
        onRegistered: (next) => setReferences(next)
      }
    )
  ] });
}
export {
  VaultWorkspace
};
