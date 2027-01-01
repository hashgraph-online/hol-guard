import { n as fetchWithGuardAuth, cs as isGuardDemoMode, r as reactExports, j as jsxRuntimeExports, al as HiMiniDocumentText, ch as HiMiniFolderOpen, aW as HiMiniExclamationTriangle, de as HiMiniHome, df as HiMiniArrowUp, c as HiMiniMagnifyingGlass, an as HiMiniArrowRight, b as HiMiniFolder, B as Badge, aJ as HiMiniShieldCheck, ah as HiMiniArrowUpTray, ak as HiMiniCommandLine, ct as HiMiniClipboardDocument, am as HiMiniCheckCircle, ao as HiMiniLockClosed, aQ as HiMiniXMark, c1 as HiMiniGlobeAlt, H as HiMiniPlus, e as HiMiniArrowPath, dg as HiMiniTrash, dh as HiMiniKey, N as HiMiniChevronDown, di as useGuardReturnCount, u as useGuardAwayNoticeShown, dj as createAnswerOrder, cM as keepLoading, d3 as WorkspacePageHeader } from "../guard-dashboard.js";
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
const MAX_PATH_COMMIT_CHUNK_KEYS = 12;
function readErrorCode(body, fallback) {
  if (body !== null && typeof body === "object" && "error" in body && typeof body.error === "string" && /^[a-z0-9_]{1,120}$/.test(body.error)) {
    return body.error;
  }
  return fallback;
}
function readErrorDetail(body) {
  if (body !== null && typeof body === "object" && "detail" in body && typeof body.detail === "string" && body.detail.trim().length > 0 && body.detail.length <= 280) {
    return body.detail.trim();
  }
  return null;
}
function readCandidates(body) {
  if (body === null || typeof body !== "object" || !("candidates" in body) || !Array.isArray(body.candidates)) {
    return void 0;
  }
  const valid = body.candidates.filter(
    (item) => item !== null && typeof item === "object" && typeof item.name === "string" && typeof item.path === "string" && typeof item.byte_len === "number"
  );
  return valid.length > 0 ? valid : void 0;
}
function friendlyErrorMessage(code, status, detail) {
  if (status === 404 && code === "vault_route_not_found") {
    return "Your local Guard daemon does not expose this Vault route yet. Update or restart HOL Guard to enable native .env import.";
  }
  if (status === 401 || status === 403) {
    if (code === "env_file_unreadable" && detail) return detail;
    return "This Vault action requires an active local dashboard session on 127.0.0.1. Refresh the dashboard from `hol-guard dashboard` and try again.";
  }
  switch (code) {
    case "env_path_empty":
      return "Enter a project folder or .env file path.";
    case "env_path_not_found":
    case "env_path_not_a_directory":
    case "env_path_not_a_file":
    case "env_file_not_found":
    case "env_file_name_invalid":
    case "env_file_too_large":
    case "env_file_not_utf8":
    case "env_parse_failed":
    case "env_file_changed":
    case "multiple_env_files":
      return detail ?? "Guard could not read a .env file at that path. Choose a folder containing a .env file or enter the full path.";
    case "native_picker_busy":
    case "native_picker_timeout":
    case "native_picker_unavailable":
    case "native_picker_failed":
      return detail ?? "Guard could not open the system file selector. Use the folder browser or enter the path directly.";
    case "vault_import_no_keys_selected":
      return "Select at least one valid key to seal.";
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
    case "vault_egress_host_invalid":
      return "Enter a valid hostname such as api.openai.com (no wildcards, protocols, paths, or private IP addresses).";
    case "vault_egress_host_limit_exceeded":
      return "Each secret can allow at most 16 egress hosts.";
    case "vault_reference_not_found":
      return "That Vault reference was not found in the local index. Refresh Vault and try again.";
    default:
      if (status === 404) {
        return "Your local Guard daemon does not expose this Vault route yet. Update or restart HOL Guard to enable native .env import.";
      }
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
function chunkPathCommitKeys(keys, chunkSize = MAX_PATH_COMMIT_CHUNK_KEYS) {
  const size = Math.max(1, chunkSize);
  const chunks = [];
  for (let i = 0; i < keys.length; i += size) {
    chunks.push(keys.slice(i, i + size));
  }
  return chunks;
}
class VaultApiError extends Error {
  constructor(code, message, status, partialResult, candidates) {
    super(message);
    this.code = code;
    this.status = status;
    this.partialResult = partialResult;
    this.candidates = candidates;
    this.name = "VaultApiError";
  }
  code;
  status;
  partialResult;
  candidates;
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
async function vaultRequest(path, body, signal, timeoutMs = 3e4) {
  assertLocalVaultOrigin();
  const timeout = AbortSignal.timeout(timeoutMs);
  const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let response;
  try {
    response = await fetchWithGuardAuth(path, {
      cache: "no-store",
      signal: requestSignal,
      ...body !== void 0 ? {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      } : {}
    });
  } catch (error) {
    if (timeout.aborted && !signal?.aborted) {
      throw new VaultApiError(
        "vault_request_timeout",
        "The local Guard daemon took too long to respond (your OS keychain may be waiting for unlock or permission). Check macOS Keychain prompts, refresh Vault, and retry."
      );
    }
    throw error;
  }
  const parsed = await response.json().catch(() => null);
  if (response.ok && parsed !== null && typeof parsed === "object") {
    return parsed;
  }
  const code = readErrorCode(parsed, "vault_request_failed");
  const detail = readErrorDetail(parsed);
  let message = friendlyErrorMessage(code, response.status, detail);
  const partialResult = extractPartialImport(parsed);
  const candidates = readCandidates(parsed);
  if (parsed !== null && typeof parsed === "object" && "index_save_failed" in parsed && parsed.index_save_failed === true && partialResult) {
    const sealed = partialResult.imported_count + partialResult.overwritten_count;
    if (sealed > 0) {
      message = `${sealed} secret${sealed === 1 ? "" : "s"} were sealed in your OS keychain, but Guard could not update the local reference index file. Check permissions on your Guard home folder and refresh.`;
    }
  }
  throw new VaultApiError(
    code,
    message,
    response.status,
    partialResult,
    candidates
  );
}
async function runChunkedImport(options) {
  let importedCount = 0;
  let overwrittenCount = 0;
  let skippedCount = 0;
  let failedCount = 0;
  let backend = "unavailable";
  let references = [];
  const results = [];
  let completed = 0;
  for (let i = 0; i < options.chunks.length; i += 1) {
    const chunk = options.chunks[i];
    try {
      const answer = await options.sendChunk(chunk);
      backend = answer.backend;
      importedCount += answer.imported_count;
      overwrittenCount += answer.overwritten_count;
      skippedCount += answer.skipped_count;
      failedCount += answer.failed_count;
      results.push(...answer.results);
      references = answer.references;
      completed += chunk.length;
      options.onProgress?.(completed, options.totalCount);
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
      const notAttempted = options.chunks.slice(i + 1).reduce((sum, rest) => sum + rest.length, 0);
      const isUnconfirmedError = !(error instanceof VaultApiError) || error.code === "vault_request_timeout";
      const unconfirmed = chunkPartial === void 0 && isUnconfirmedError ? chunk.length : 0;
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
function fetchVaultReferences(signal) {
  return vaultRequest(
    "/v1/vault/references",
    void 0,
    signal
  );
}
function pickVaultNativePath(mode, startPath = "", signal) {
  return vaultRequest(
    "/v1/vault/pick-native",
    startPath ? { mode, start_path: startPath } : { mode },
    signal,
    165e3
  );
}
function browseVaultEnvDir(path = "", query = "", signal) {
  return vaultRequest(
    "/v1/vault/browse-env",
    query ? { path, query } : { path },
    signal
  );
}
function previewVaultEnvPath(path, signal) {
  return vaultRequest(
    "/v1/vault/import-env-preview",
    { path },
    signal
  );
}
function commitVaultEnvPath(options) {
  const chunks = chunkPathCommitKeys(options.keys);
  return runChunkedImport({
    scope: options.scope,
    chunks,
    totalCount: options.keys.length,
    onProgress: options.onProgress,
    sendChunk: (keyChunk) => vaultRequest(
      "/v1/vault/import-env-commit",
      {
        path: options.path,
        content_digest: options.contentDigest,
        scope: options.scope,
        keys: keyChunk,
        overwrite: options.overwrite
      },
      options.signal,
      6e4
    )
  });
}
function importVaultEnvEntries(options) {
  const chunks = chunkImportEntries(
    options.scope,
    options.overwrite,
    options.entries
  );
  return runChunkedImport({
    scope: options.scope,
    chunks,
    totalCount: options.entries.length,
    onProgress: options.onProgress,
    sendChunk: (chunk) => vaultRequest(
      "/v1/vault/import-env",
      {
        scope: options.scope,
        overwrite: options.overwrite,
        entries: chunk
      },
      options.signal,
      6e4
    )
  });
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
function updateVaultReferencePolicy(reference, allowedHosts, allowDirectEnv, signal) {
  return vaultRequest(
    "/v1/vault/references/policy",
    {
      reference,
      allowed_hosts: allowedHosts,
      ...allowDirectEnv !== void 0 ? { allow_direct_env: allowDirectEnv } : {}
    },
    signal
  );
}
function formatFileSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}
function EnvPathBrowser({
  busy,
  conflictCandidates,
  onPreviewPath
}) {
  const [pathInput, setPathInput] = reactExports.useState("");
  const [listing, setListing] = reactExports.useState(null);
  const [loadingDir, setLoadingDir] = reactExports.useState(false);
  const [pickingMode, setPickingMode] = reactExports.useState(
    null
  );
  const [browseError, setBrowseError] = reactExports.useState(null);
  const [dirFilter, setDirFilter] = reactExports.useState("");
  const requestIdRef = reactExports.useRef(0);
  const mountedRef = reactExports.useRef(true);
  const onPreviewPathRef = reactExports.useRef(onPreviewPath);
  onPreviewPathRef.current = onPreviewPath;
  const loadDirectory = reactExports.useCallback(async (targetPath, query = "") => {
    const requestId = requestIdRef.current + 1;
    requestIdRef.current = requestId;
    setLoadingDir(true);
    setBrowseError(null);
    if (!query) setDirFilter("");
    try {
      const response = await browseVaultEnvDir(targetPath, query);
      if (!mountedRef.current || requestIdRef.current !== requestId) return;
      setListing(response);
      if (!query) setPathInput(response.current_path);
    } catch (error) {
      if (!mountedRef.current || requestIdRef.current !== requestId) return;
      if (error instanceof VaultApiError && error.code === "env_path_not_a_directory") {
        onPreviewPathRef.current(targetPath);
        return;
      }
      setBrowseError(
        error instanceof VaultApiError ? error.message : "Guard could not browse that folder. Check that the local daemon is running."
      );
    } finally {
      if (mountedRef.current && requestIdRef.current === requestId) {
        setLoadingDir(false);
      }
    }
  }, []);
  reactExports.useEffect(() => {
    mountedRef.current = true;
    void loadDirectory("");
    return () => {
      mountedRef.current = false;
      requestIdRef.current += 1;
    };
  }, [loadDirectory]);
  const handleNativePick = async (mode) => {
    if (busy || pickingMode !== null) return;
    setBrowseError(null);
    setPickingMode(mode);
    try {
      const picked = await pickVaultNativePath(
        mode,
        listing?.current_path || pathInput.trim()
      );
      if (!mountedRef.current || picked.cancelled) return;
      if (mode === "file") {
        requestIdRef.current += 1;
        setLoadingDir(false);
        setPathInput(picked.path);
        onPreviewPathRef.current(picked.path);
        return;
      }
      setPathInput(picked.path);
      await loadDirectory(picked.path);
    } catch (error) {
      if (!mountedRef.current) return;
      setBrowseError(
        error instanceof VaultApiError ? error.message : "Guard could not open the system file selector. Use the folder browser or path box below."
      );
    } finally {
      if (mountedRef.current) {
        setPickingMode(null);
      }
    }
  };
  const handlePathSubmit = (event) => {
    event.preventDefault();
    const trimmed = pathInput.trim();
    if (!trimmed || busy || pickingMode !== null) return;
    const base = trimmed.split(/[\\/]/).filter(Boolean).pop() ?? "";
    if (base === ".env" || base.startsWith(".env.")) {
      requestIdRef.current += 1;
      setLoadingDir(false);
      onPreviewPathRef.current(trimmed);
      return;
    }
    void loadDirectory(trimmed);
  };
  const filteredDirectories = reactExports.useMemo(() => {
    const dirs = listing?.directories ?? [];
    const needle = dirFilter.trim().toLowerCase();
    if (!needle) return dirs;
    return dirs.filter((dir) => dir.name.toLowerCase().includes(needle));
  }, [dirFilter, listing]);
  const envFiles = listing?.env_files ?? [];
  const canGoUp = Boolean(
    listing?.parent_path && listing.parent_path !== listing.current_path
  );
  const atHome = Boolean(
    listing?.home_path && listing.current_path === listing.home_path
  );
  const controlsDisabled = busy || pickingMode !== null;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-3", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "button",
        {
          type: "button",
          disabled: controlsDisabled,
          onClick: () => void handleNativePick("file"),
          className: "inline-flex min-h-11 items-center gap-2 whitespace-nowrap rounded-lg bg-brand-blue px-4 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-45",
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniDocumentText, { className: "h-4 w-4 shrink-0", "aria-hidden": "true" }),
            pickingMode === "file" ? "Waiting for system selector…" : "Choose .env file…"
          ]
        }
      ),
      /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "button",
        {
          type: "button",
          disabled: controlsDisabled,
          onClick: () => void handleNativePick("folder"),
          className: "inline-flex min-h-11 items-center gap-2 whitespace-nowrap rounded-lg border border-brand-dark/15 bg-white px-4 text-sm font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-45",
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              HiMiniFolderOpen,
              {
                className: "h-4 w-4 shrink-0 text-brand-blue",
                "aria-hidden": "true"
              }
            ),
            pickingMode === "folder" ? "Waiting for system selector…" : "Choose folder…"
          ]
        }
      )
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "form",
      {
        onSubmit: handlePathSubmit,
        className: "flex flex-col gap-2 sm:flex-row",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "min-w-0 flex-1", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "sr-only", children: "Project folder or .env file path" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              "input",
              {
                value: pathInput,
                onChange: (event) => {
                  if (loadingDir) {
                    requestIdRef.current += 1;
                    setLoadingDir(false);
                  }
                  setPathInput(event.target.value);
                },
                placeholder: "~/Projects/my-app or /path/to/.env",
                spellCheck: false,
                autoComplete: "off",
                disabled: controlsDisabled,
                className: "min-h-11 w-full rounded-lg border border-brand-dark/15 bg-white px-3 font-mono text-xs text-brand-dark outline-none placeholder:text-brand-dark/45 focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25 disabled:opacity-50"
              }
            )
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            "button",
            {
              type: "submit",
              disabled: controlsDisabled || !pathInput.trim(),
              className: "inline-flex min-h-11 shrink-0 items-center justify-center gap-1.5 rounded-lg border border-brand-dark/15 bg-surface-1 px-4 text-sm font-semibold text-brand-dark hover:bg-surface-2 disabled:opacity-45",
              children: busy ? "Reading…" : "Go"
            }
          )
        ]
      }
    ),
    browseError ? /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "div",
      {
        role: "alert",
        className: "flex items-start gap-2.5 rounded-xl border border-amber-200 bg-amber-50 p-3.5 text-xs leading-5 text-amber-950",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            HiMiniExclamationTriangle,
            {
              className: "mt-0.5 h-4 w-4 shrink-0 text-amber-700",
              "aria-hidden": "true"
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: browseError })
        ]
      }
    ) : null,
    conflictCandidates.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-brand-blue/35 bg-brand-blue/[0.04] p-3.5", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs font-semibold text-brand-dark", children: "Choose which .env file to import:" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-2 divide-y divide-brand-dark/10", children: conflictCandidates.map((file) => /* @__PURE__ */ jsxRuntimeExports.jsx("li", { children: /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "button",
        {
          type: "button",
          disabled: controlsDisabled,
          onClick: () => onPreviewPath(file.path),
          className: "flex min-h-10 w-full items-center justify-between gap-2 py-2 text-left text-xs hover:text-brand-blue disabled:opacity-50",
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex min-w-0 items-center gap-2 font-mono font-semibold text-brand-dark", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                HiMiniDocumentText,
                {
                  className: "h-4 w-4 shrink-0 text-brand-blue",
                  "aria-hidden": "true"
                }
              ),
              /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "truncate", children: file.name })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "shrink-0 font-mono text-[11px] text-brand-dark/55", children: formatFileSize(file.byte_len) })
          ]
        }
      ) }, file.path)) })
    ] }) : null,
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "overflow-hidden rounded-xl border border-brand-dark/15 bg-white", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center justify-between gap-2 border-b border-brand-dark/10 bg-surface-1/70 px-3 py-2", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-1.5", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs(
            "button",
            {
              type: "button",
              disabled: controlsDisabled || loadingDir || !listing?.home_path || atHome,
              onClick: () => listing?.home_path && void loadDirectory(listing.home_path),
              className: "inline-flex min-h-9 items-center gap-1 rounded-lg border border-brand-dark/15 bg-white px-2.5 text-xs font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-40",
              "aria-label": "Go to home folder",
              children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniHome, { className: "h-3.5 w-3.5", "aria-hidden": "true" }),
                "Home"
              ]
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsxs(
            "button",
            {
              type: "button",
              disabled: controlsDisabled || loadingDir || !canGoUp,
              onClick: () => listing?.parent_path && void loadDirectory(listing.parent_path),
              className: "inline-flex min-h-9 items-center gap-1 rounded-lg border border-brand-dark/15 bg-white px-2.5 text-xs font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-40",
              "aria-label": "Go up one folder",
              children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowUp, { className: "h-3.5 w-3.5", "aria-hidden": "true" }),
                "Up"
              ]
            }
          )
        ] }),
        (listing?.directories.length ?? 0) > 8 || listing?.directories_truncated || dirFilter.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "relative min-w-0 flex-1 sm:max-w-[200px]", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            HiMiniMagnifyingGlass,
            {
              className: "pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-brand-dark/45",
              "aria-hidden": "true"
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "sr-only", children: "Filter folders" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            "input",
            {
              value: dirFilter,
              disabled: controlsDisabled,
              onChange: (event) => {
                const next = event.target.value;
                setDirFilter(next);
                if (listing?.current_path && (listing.directories_truncated || (listing.total_directories ?? 0) > 200)) {
                  void loadDirectory(listing.current_path, next);
                }
              },
              placeholder: "Filter folders",
              className: "min-h-9 w-full rounded-lg border border-brand-dark/15 bg-white pl-8 pr-2.5 text-xs text-brand-dark outline-none placeholder:text-brand-dark/45 focus:border-brand-blue"
            }
          )
        ] }) : /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-[11px] font-medium text-brand-dark/60", children: "Hidden .env files always shown · never scans node_modules" })
      ] }),
      listing?.directories_truncated ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "border-b border-brand-dark/10 bg-amber-50/70 px-3.5 py-2 text-[11px] text-amber-950", children: [
        "Showing the first ",
        listing.directories.length,
        " of",
        " ",
        listing.total_directories ?? listing.directories.length,
        " folders — type in ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-semibold", children: "Filter folders" }),
        " or use ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-semibold", children: "Choose folder…" }),
        " above."
      ] }) : null,
      loadingDir && !listing ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "px-4 py-8 text-center text-xs text-brand-dark/60", children: "Loading folders from local daemon…" }) : /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "max-h-60 divide-y divide-brand-dark/10 overflow-y-auto", children: [
        envFiles.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "bg-brand-blue/[0.04] px-3 py-2", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mb-1.5 text-[11px] font-semibold text-brand-blue", children: ".env files in this folder" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "space-y-1.5", children: envFiles.map((file) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
            "button",
            {
              type: "button",
              disabled: controlsDisabled,
              onClick: () => onPreviewPath(file.path),
              className: "flex min-h-11 w-full items-center justify-between gap-3 rounded-lg border border-brand-blue/30 bg-white px-3 py-2 text-left hover:border-brand-blue hover:bg-brand-blue/[0.04] focus:outline-none focus:ring-2 focus:ring-brand-blue/30 disabled:opacity-50",
              children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex min-w-0 items-center gap-2", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    HiMiniDocumentText,
                    {
                      className: "h-4 w-4 shrink-0 text-brand-blue",
                      "aria-hidden": "true"
                    }
                  ),
                  /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "truncate font-mono text-xs font-semibold text-brand-dark", children: file.name }),
                  /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "shrink-0 font-mono text-[11px] text-brand-dark/55", children: formatFileSize(file.byte_len) })
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex shrink-0 items-center gap-1 text-xs font-semibold text-brand-blue", children: [
                  "Preview keys",
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    HiMiniArrowRight,
                    {
                      className: "h-3.5 w-3.5",
                      "aria-hidden": "true"
                    }
                  )
                ] })
              ]
            },
            file.path
          )) })
        ] }) : null,
        filteredDirectories.length > 0 ? filteredDirectories.map((dir) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "button",
          {
            type: "button",
            disabled: controlsDisabled || loadingDir,
            onClick: () => void loadDirectory(dir.path),
            className: "flex min-h-10 w-full items-center justify-between gap-2 px-3.5 py-2 text-left text-xs text-brand-dark hover:bg-surface-1 disabled:opacity-50",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex min-w-0 items-center gap-2.5", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  HiMiniFolder,
                  {
                    className: `h-4 w-4 shrink-0 ${dir.has_env ? "text-brand-blue" : "text-brand-dark/45"}`,
                    "aria-hidden": "true"
                  }
                ),
                /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "truncate font-medium", children: dir.name })
              ] }),
              dir.has_env ? /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: "success", children: "has .env" }) : null
            ]
          },
          dir.path
        )) : envFiles.length === 0 ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "px-4 py-6 text-center text-xs text-brand-dark/60", children: dirFilter ? `No folders match “${dirFilter}”.` : "No .env files or subfolders here." }) : null
      ] })
    ] })
  ] });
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
  previewing,
  conflictCandidates,
  onPreviewPath,
  onSelectFile,
  onPasteContent
}) {
  const [dragActive, setDragActive] = reactExports.useState(false);
  const [cliCopied, setCliCopied] = reactExports.useState(false);
  const terminalCliExample = `hol-guard secrets set 'guard-secret://native/${normalizedScope}/API_TOKEN#value' --value-stdin --json`;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    "div",
    {
      className: "space-y-4 px-5 py-5 sm:px-7",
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
      children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm font-semibold text-brand-dark", children: "Choose a project folder or .env file" }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-xs leading-5 text-brand-dark/70", children: [
            "Your local Guard daemon reads the file directly — secret values never enter this browser, and hidden",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
            " files are always visible."
          ] })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          EnvPathBrowser,
          {
            busy: previewing,
            conflictCandidates,
            onPreviewPath
          }
        ),
        parseError ? /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "div",
          {
            role: "alert",
            className: "flex items-start gap-3 rounded-xl border border-red-200 bg-red-50 p-3.5 text-xs leading-5 text-red-800",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                HiMiniExclamationTriangle,
                {
                  className: "mt-0.5 h-4 w-4 shrink-0 text-red-700",
                  "aria-hidden": "true"
                }
              ),
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: parseError })
            ]
          }
        ) : null,
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start gap-2.5 rounded-xl border border-brand-dark/10 bg-surface-1/60 px-3.5 py-3 text-xs leading-5 text-brand-dark/75", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            HiMiniShieldCheck,
            {
              className: "mt-0.5 h-4 w-4 shrink-0 text-brand-blue",
              "aria-hidden": "true"
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-semibold text-brand-dark", children: "Daemon-only custody:" }),
            " ",
            "Only key names and byte sizes return to this page for review. Values seal over loopback with AES-256-GCM and zeroize in Rust RAM."
          ] })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "details",
          {
            className: `rounded-xl border px-4 py-3 text-xs text-brand-dark/75 ${dragActive ? "border-brand-blue bg-brand-blue/[0.06]" : "border-brand-dark/10 bg-surface-1/60"}`,
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "cursor-pointer list-none font-semibold text-brand-dark [&::-webkit-details-marker]:hidden", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex items-center gap-2", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  HiMiniArrowUpTray,
                  {
                    className: "h-4 w-4 text-brand-blue",
                    "aria-hidden": "true"
                  }
                ),
                "Or drag a .env file here / paste contents blind"
              ] }) }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-2 leading-5", children: [
                "Drag a ",
                /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
                " file anywhere onto this dialog, or copy its contents from your editor, click the box below, and paste. Pasted text is captured before display so nothing secret appears on screen."
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                "textarea",
                {
                  value: "",
                  rows: 2,
                  autoComplete: "off",
                  spellCheck: false,
                  placeholder: "Click here and paste — nothing will be shown",
                  "aria-label": "Paste .env file contents; pasted text is never displayed",
                  onPaste: (event) => {
                    event.preventDefault();
                    const content = event.clipboardData.getData("text/plain");
                    if (content.trim()) {
                      onPasteContent(content);
                    }
                  },
                  onChange: () => {
                  },
                  className: "mt-2.5 w-full cursor-pointer rounded-lg border border-dashed border-brand-blue/50 bg-white p-2.5 text-[11px] leading-5 text-brand-dark outline-none placeholder:text-brand-dark/50 focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                }
              )
            ]
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { className: "rounded-xl border border-brand-dark/10 bg-surface-1/60 px-4 py-3 text-xs text-brand-dark/75", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "cursor-pointer list-none font-semibold text-brand-dark [&::-webkit-details-marker]:hidden", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex items-center gap-2", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              HiMiniCommandLine,
              {
                className: "h-4 w-4 text-brand-blue",
                "aria-hidden": "true"
              }
            ),
            "Prefer the terminal?"
          ] }) }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 leading-5", children: "Save any single secret directly into your OS keychain without echoing it:" }),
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
      ]
    }
  );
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
  const [runCopied, setRunCopied] = reactExports.useState(false);
  const runCommand = "hol-guard secrets run --env-file .env.guard -- npm test";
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
              backendDisplayName(result.backend)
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
      /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "text-sm font-semibold text-brand-dark", children: "Next steps to keep your project clean" }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("ol", { className: "divide-y divide-brand-dark/10 text-xs leading-5 text-brand-dark/80", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { className: "py-3", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold text-brand-dark", children: "1. Copy a value-free reference map (.env.guard)" }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1", children: [
            "Keep key names and",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "guard-secret://" }),
            " handles in your project without plaintext credentials."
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
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold text-brand-dark", children: "2. Remove plaintext values from .env" }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1", children: [
            "Once your project uses Vault references, scrub plaintext keys from",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
            " (and keep",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env*" }),
            " in",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".gitignore" }),
            ") so coding agents cannot read an old copy on disk."
          ] })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { className: "py-3", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold text-brand-dark", children: "3. Run commands without exposing keys to agents or undeclared hosts" }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1", children: [
            "Set each secret's allowed HTTPS hosts via",
            " ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-semibold text-brand-dark", children: "Egress" }),
            ", then launch commands through the local Vault broker:"
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "mt-2 block overflow-x-auto rounded-lg border border-brand-dark/10 bg-white p-2.5 font-mono text-[11px] text-brand-dark", children: runCommand }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs(
            "button",
            {
              type: "button",
              onClick: async () => {
                try {
                  await navigator.clipboard?.writeText(runCommand);
                  setRunCopied(true);
                } catch {
                  setRunCopied(false);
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
                runCopied ? "Copied run command" : "Copy run command"
              ]
            }
          )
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
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs text-brand-dark/65", children: daemonHosted ? "Values stay in the local daemon — never loaded into this browser." : "Values remain hidden and clear immediately when done." }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex shrink-0 justify-end gap-3", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "button",
          {
            type: "button",
            disabled: importing,
            onClick: onCancel,
            className: "min-h-11 whitespace-nowrap rounded-lg px-4 py-2.5 text-sm font-semibold text-brand-dark/70 hover:bg-surface-1 disabled:opacity-40",
            children: daemonHosted ? "Cancel" : "Cancel & clear memory"
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "button",
          {
            type: "button",
            disabled: importing || !scopeValid || selectedRows.length === 0,
            onClick: onImport,
            className: "inline-flex min-h-11 shrink-0 items-center gap-2 whitespace-nowrap rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-45",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniLockClosed, { className: "h-4 w-4 shrink-0", "aria-hidden": "true" }),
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
function VaultDialogShell({
  open,
  busy,
  titleId,
  title,
  subtitle,
  closeLabel,
  initialFocusRef,
  initialFocusKey,
  headerFooter,
  onClose,
  children
}) {
  const dialogRef = reactExports.useRef(null);
  const onCloseRef = reactExports.useRef(onClose);
  onCloseRef.current = onClose;
  const busyRef = reactExports.useRef(busy);
  busyRef.current = busy;
  const getFocusables = () => Array.from(
    dialogRef.current?.querySelectorAll(
      "button:not([disabled]), input:not([disabled]), summary"
    ) ?? []
  ).filter((el) => {
    const closedDetails = el.closest("details:not([open])");
    return !closedDetails || el.tagName === "SUMMARY";
  });
  reactExports.useEffect(() => {
    if (!open) return;
    if (initialFocusRef?.current) {
      initialFocusRef.current.focus();
      return;
    }
    if (dialogRef.current?.contains(document.activeElement)) {
      return;
    }
    const preferred = dialogRef.current?.querySelector(
      "input:not([disabled])"
    );
    (preferred ?? getFocusables()[0] ?? dialogRef.current)?.focus();
  }, [open, initialFocusKey, initialFocusRef]);
  reactExports.useEffect(() => {
    if (!open) return;
    const onKeyDown = (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        if (!busyRef.current) onCloseRef.current();
        return;
      }
      if (event.key !== "Tab") return;
      const items = getFocusables();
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
  }, [open]);
  if (!open) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsx(
    "div",
    {
      className: "fixed inset-0 z-50 flex items-end justify-center bg-brand-dark/60 p-3 backdrop-blur-sm sm:items-center sm:p-6",
      role: "presentation",
      onMouseDown: (event) => {
        if (event.target === event.currentTarget && !busy) onClose();
      },
      children: /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "div",
        {
          ref: dialogRef,
          tabIndex: -1,
          role: "dialog",
          "aria-modal": "true",
          "aria-labelledby": titleId,
          className: "max-h-[min(840px,calc(100vh-24px))] w-full max-w-2xl overflow-y-auto rounded-2xl bg-white shadow-2xl outline-none",
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "border-b border-brand-dark/10 px-5 py-5 sm:px-7", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start justify-between gap-4", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "h2",
                    {
                      id: titleId,
                      className: "text-2xl font-semibold tracking-tight text-brand-dark",
                      children: title
                    }
                  ),
                  /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1.5 text-sm leading-6 text-brand-dark/75", children: subtitle })
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "button",
                  {
                    type: "button",
                    disabled: busy,
                    onClick: onClose,
                    className: "min-h-11 min-w-11 rounded-lg p-2.5 text-brand-dark/50 hover:bg-surface-1 hover:text-brand-dark disabled:opacity-40",
                    "aria-label": closeLabel,
                    children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniXMark, { className: "h-5 w-5", "aria-hidden": "true" })
                  }
                )
              ] }),
              headerFooter
            ] }),
            children
          ]
        }
      )
    }
  );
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
  const [stagedPath, setStagedPath] = reactExports.useState(null);
  const [selectedIds, setSelectedIds] = reactExports.useState(/* @__PURE__ */ new Set());
  const [previewing, setPreviewing] = reactExports.useState(false);
  const [conflictCandidates, setConflictCandidates] = reactExports.useState([]);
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
    setStagedPath(null);
    setSelectedIds(/* @__PURE__ */ new Set());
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
  const handlePreviewPath = async (path) => {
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
          `No KEY=VALUE entries were found in ${preview.file_name}. Choose a standard .env file.`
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
        reason: r.reason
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
        truncated: false
      });
      setStagedPath({ filePath: preview.file_path, fileDigest: preview.file_digest });
      if (preview.suggested_scope && isValidVaultSegment(preview.suggested_scope)) {
        setScope(preview.suggested_scope);
      }
      setSelectedIds(new Set(rows.filter((r) => r.status === "valid").map((r) => r.id)));
      setStep("review");
    } catch (error) {
      if (!openRef.current || epoch !== readEpochRef.current) return;
      if (error instanceof VaultApiError && error.code === "multiple_env_files" && error.candidates?.length) {
        setConflictCandidates(error.candidates);
      }
      setParseError(
        error instanceof VaultApiError ? error.message : "Guard could not preview that .env path. Check that your local Guard daemon is running."
      );
    } finally {
      if (openRef.current && epoch === readEpochRef.current) {
        setPreviewing(false);
      }
    }
  };
  const stageParsedContent = (source, content) => {
    const epoch = readEpochRef.current;
    let parsed;
    try {
      parsed = parseDotEnvContent(source, content);
    } catch (error) {
      setParseError(
        error instanceof Error ? error.message : "Guard could not parse this .env content. Select a standard .env file."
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
        source === "pasted contents" ? "No KEY=VALUE entries were found in the pasted text. Copy the full contents of a standard .env file." : "No KEY=VALUE entries were found in this file. Select a standard .env file."
      );
      return false;
    }
    setStagedPath(null);
    valuesRef.current = parsed.values;
    setSummary(parsed.summary);
    setSelectedIds(
      new Set(
        parsed.summary.rows.filter((row) => row.status === "valid").map((row) => row.id)
      )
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
  const handleFile = async (file) => {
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
        error instanceof Error ? error.message : "Guard could not read this file. Drop a UTF-8 .env file and try again."
      );
    }
  };
  const handleParsedContent = (content) => {
    resetForInput();
    stageParsedContent("pasted contents", content);
  };
  const toggleRow = (id) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  const finishImport = (answer) => {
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
    setStagedPath(null);
    setResult(answer);
    setStep("done");
  };
  const handleImportError = (error) => {
    if (error instanceof VaultApiError && error.partialResult) {
      onImported(error.partialResult.references);
    }
    setImportError(
      error instanceof VaultApiError ? error.message : "Guard could not seal these entries into your OS keychain. Check that the local daemon is running and try again."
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
          onProgress: (done, total) => setProgress({ done, total })
        });
        finishImport(answer);
      } catch (error) {
        handleImportError(error);
      } finally {
        setImporting(false);
      }
      return;
    }
    if (!valuesRef.current) return;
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
      finishImport(answer);
    } catch (error) {
      handleImportError(error);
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
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    VaultDialogShell,
    {
      open,
      busy: importing,
      titleId: "vault-env-import-title",
      title: `Import a .env file into ${storeName}`,
      subtitle: "Your local Guard daemon reads and seals values directly over 127.0.0.1 — never shown, logged, or stored in your browser.",
      closeLabel: "Close import dialog",
      initialFocusRef: step === "done" ? doneButtonRef : void 0,
      initialFocusKey: step,
      onClose: handleClose,
      headerFooter: /* @__PURE__ */ jsxRuntimeExports.jsx(
        "ol",
        {
          className: "mt-5 grid grid-cols-3 gap-2 text-xs font-semibold text-brand-dark/50",
          "aria-label": "Import steps",
          children: [
            { id: "select", label: "Choose .env" },
            { id: "review", label: "Review keys" },
            { id: "done", label: "Clean up" }
          ].map((item, index) => {
            const active = step === item.id;
            const complete = step === "review" && index === 0 || step === "done" && index < 2;
            return /* @__PURE__ */ jsxRuntimeExports.jsxs(
              "li",
              {
                className: `border-t-2 pt-2 ${active ? "border-brand-blue text-brand-dark" : complete ? "border-emerald-600 text-emerald-700" : "border-brand-dark/15"}`,
                children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "font-mono", children: [
                    "0",
                    index + 1
                  ] }),
                  " ",
                  /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "ml-1 hidden sm:inline", children: item.label })
                ]
              },
              item.id
            );
          })
        }
      ),
      children: [
        step === "select" ? /* @__PURE__ */ jsxRuntimeExports.jsx(
          EnvSelectStep,
          {
            normalizedScope,
            parseError,
            previewing,
            conflictCandidates,
            onPreviewPath: (path) => void handlePreviewPath(path),
            onSelectFile: (file) => void handleFile(file),
            onPasteContent: handleParsedContent
          }
        ) : null,
        step === "review" && summary ? /* @__PURE__ */ jsxRuntimeExports.jsx(
          EnvReviewStep,
          {
            summary,
            daemonHosted: Boolean(stagedPath),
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
              setStagedPath(null);
              setSummary(null);
              setImportError(null);
              setStep("select");
            },
            onCancel: handleClose,
            onImport: () => void handleImport()
          }
        ) : null,
        step === "done" && result ? /* @__PURE__ */ jsxRuntimeExports.jsx(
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
  );
}
function ManualReferenceDialog({
  open,
  backend,
  existingReferences,
  onClose,
  onRegistered
}) {
  const [mode, setMode] = reactExports.useState("direct");
  const [scope, setScope] = reactExports.useState("default");
  const [name, setName] = reactExports.useState("");
  const [field, setField] = reactExports.useState("value");
  const [overwriteForRef, setOverwriteForRef] = reactExports.useState(null);
  const [hasValue, setHasValue] = reactExports.useState(false);
  const [copied, setCopied] = reactExports.useState(false);
  const [copyError, setCopyError] = reactExports.useState(false);
  const [saved, setSaved] = reactExports.useState(false);
  const [savedState, setSavedState] = reactExports.useState(null);
  const [saving, setSaving] = reactExports.useState(false);
  const [saveError, setSaveError] = reactExports.useState(null);
  const valueInputRef = reactExports.useRef(null);
  const doneButtonRef = reactExports.useRef(null);
  const storeName = backendDisplayName(backend);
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
  const overwrite = overwriteForRef === reference;
  const existsAlready = reactExports.useMemo(
    () => existingReferences.some((item) => item.reference === reference),
    [existingReferences, reference]
  );
  const command = `hol-guard secrets set '${reference}' --value-stdin --json`;
  const clearValueInput = () => {
    if (valueInputRef.current) valueInputRef.current.value = "";
    setHasValue(false);
  };
  reactExports.useEffect(() => {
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
  reactExports.useEffect(() => {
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
        "Multiline values and control characters are not supported by the native keychain format. Base64-encode multiline keys first."
      );
      return;
    }
    if (utf8ByteLength(rawValue) > MAX_SECRET_VALUE_BYTES) {
      setSaveError(
        `This value exceeds the ${Math.round(MAX_SECRET_VALUE_BYTES / 1024)} KB per-secret limit.`
      );
      return;
    }
    if (existsAlready && !overwrite) {
      setSaveError(
        "This reference already exists in Vault. Check Overwrite existing secret to replace it."
      );
      return;
    }
    setSaving(true);
    setSaveError(null);
    try {
      const answer = await importVaultEnvEntries({
        scope: draft.scope,
        overwrite,
        entries: [{ name: draft.name, field: draft.field, value: rawValue }]
      });
      clearValueInput();
      if (answer.failed_count > 0) {
        const code = answer.results[0]?.error_code;
        setSaveError(
          `Guard could not seal this secret${code ? ` (${code})` : ""}. Check keychain access and try again.`
        );
        return;
      }
      if (answer.imported_count === 0 && answer.overwritten_count === 0 && answer.skipped_count > 0) {
        if (answer.references.length > 0) {
          onRegistered(answer.references);
        }
        setSaveError(
          "This secret already exists in your OS keychain. Check Overwrite existing secret to replace it."
        );
        return;
      }
      onRegistered(answer.references);
      setSavedState("available");
      setSaved(true);
    } catch (error) {
      setSaveError(
        error instanceof VaultApiError ? error.message : "Guard could not seal this secret into your OS keychain."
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
        source: "cli"
      });
      onRegistered(response.references);
      setSavedState(response.state ?? null);
      setSaved(true);
    } catch (error) {
      setSaveError(
        error instanceof VaultApiError ? error.message : "Guard could not register this reference in the local daemon index."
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
  const switchMode = (next) => {
    if (next === "terminal") clearValueInput();
    setMode(next);
    setSaveError(null);
  };
  return /* @__PURE__ */ jsxRuntimeExports.jsx(
    VaultDialogShell,
    {
      open,
      busy: saving,
      titleId: "vault-dialog-title",
      title: "Add a single secret",
      subtitle: `Seal one key directly into ${storeName} over loopback, or save it from your terminal with hidden stdin.`,
      closeLabel: "Close dialog",
      initialFocusRef: saved ? doneButtonRef : void 0,
      initialFocusKey: saved,
      onClose: handleClose,
      headerFooter: !saved ? /* @__PURE__ */ jsxRuntimeExports.jsx(
        "div",
        {
          className: "mt-4 inline-flex rounded-lg border border-brand-dark/15 bg-surface-1 p-1 text-xs font-semibold",
          role: "tablist",
          "aria-label": "Secret entry method",
          children: [
            { id: "direct", label: "Enter in dashboard" },
            { id: "terminal", label: "Save via terminal" }
          ].map((tab) => /* @__PURE__ */ jsxRuntimeExports.jsx(
            "button",
            {
              type: "button",
              role: "tab",
              "aria-selected": mode === tab.id,
              onClick: () => switchMode(tab.id),
              className: `min-h-9 rounded-md px-3 transition-colors ${mode === tab.id ? "bg-white text-brand-dark shadow-sm" : "text-brand-dark/65 hover:text-brand-dark"}`,
              children: tab.label
            },
            tab.id
          ))
        }
      ) : null,
      children: saved ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-4 px-5 py-7 sm:px-7", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "div",
          {
            className: `flex items-start gap-3 rounded-xl border p-4 ${confirmedAvailable ? "border-emerald-200 bg-emerald-50" : "border-amber-200 bg-amber-50"}`,
            role: "status",
            children: [
              confirmedAvailable ? /* @__PURE__ */ jsxRuntimeExports.jsx(
                HiMiniCheckCircle,
                {
                  className: "mt-0.5 h-6 w-6 shrink-0 text-emerald-700",
                  "aria-hidden": "true"
                }
              ) : /* @__PURE__ */ jsxRuntimeExports.jsx(
                HiMiniExclamationTriangle,
                {
                  className: "mt-0.5 h-6 w-6 shrink-0 text-amber-700",
                  "aria-hidden": "true"
                }
              ),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "p",
                  {
                    className: `font-semibold ${confirmedAvailable ? "text-emerald-950" : "text-amber-950"}`,
                    children: savedTitle
                  }
                ),
                /* @__PURE__ */ jsxRuntimeExports.jsxs(
                  "p",
                  {
                    className: `mt-1 text-sm leading-6 ${confirmedAvailable ? "text-emerald-900" : "text-amber-900"}`,
                    children: [
                      "Handle: ",
                      /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: reference }),
                      ".",
                      " ",
                      savedDetail
                    ]
                  }
                )
              ] })
            ]
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex justify-end", children: /* @__PURE__ */ jsxRuntimeExports.jsx(
          "button",
          {
            ref: doneButtonRef,
            type: "button",
            onClick: handleClose,
            className: "min-h-11 rounded-lg bg-brand-dark px-5 py-2.5 text-sm font-semibold text-white hover:bg-brand-blue",
            children: "Done"
          }
        ) })
      ] }) : /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "form",
        {
          onSubmit: (event) => {
            event.preventDefault();
            if (mode === "direct") void handleDirectSeal();
            else void handleTerminalRegister();
          },
          className: "space-y-5 px-5 py-6 sm:px-7",
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "grid gap-4 sm:grid-cols-3", children: [
              { label: "Secret name", val: name, set: setName, ph: "OPENAI_API_KEY", auto: true },
              { label: "Scope (project)", val: scope, set: setScope, ph: "default", auto: false },
              { label: "Field", val: field, set: setField, ph: "value", auto: false }
            ].map((item) => /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "text-sm font-semibold text-brand-dark", children: [
              item.label,
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                "input",
                {
                  autoFocus: item.auto,
                  value: item.val,
                  disabled: saving,
                  onChange: (event) => item.set(event.target.value),
                  placeholder: item.ph,
                  className: "mt-1.5 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 font-mono text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                }
              )
            ] }, item.label)) }),
            draft.name && !validDraft ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "-mt-2 text-xs leading-5 text-red-700", role: "alert", children: "Use letters, numbers, periods, underscores, or hyphens. Each segment must be 63 bytes or fewer. Name and field cannot be “latest”." }) : null,
            mode === "direct" ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-3", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "block text-sm font-semibold text-brand-dark", children: [
                "Secret value (write-only, never shown)",
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "input",
                  {
                    ref: valueInputRef,
                    type: "password",
                    autoComplete: "new-password",
                    spellCheck: false,
                    disabled: saving,
                    onChange: (event) => setHasValue(event.target.value.length > 0),
                    placeholder: "Paste or type the secret value",
                    className: "mt-1.5 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
                  }
                )
              ] }),
              validDraft ? /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "truncate font-mono text-xs text-brand-dark/65", children: [
                "Handle: ",
                reference
              ] }) : null,
              existsAlready ? /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex cursor-pointer items-start gap-2.5 rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs leading-5 text-amber-950", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "input",
                  {
                    type: "checkbox",
                    checked: overwrite,
                    disabled: saving,
                    onChange: (event) => setOverwriteForRef(
                      event.target.checked ? reference : null
                    ),
                    className: "mt-0.5 h-4 w-4 rounded border-amber-400 text-brand-blue focus:ring-brand-blue"
                  }
                ),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-semibold", children: "Overwrite existing secret" }),
                  " ",
                  "— this reference already exists in ",
                  storeName,
                  "."
                ] })
              ] }) : null
            ] }) : /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-brand-dark/10 bg-surface-1 p-4 sm:p-5", children: [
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
                  /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs leading-5 text-brand-dark/75", children: "Guard prompts for the value without echoing it. Nothing secret touches this browser tab." })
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
            saveError ? /* @__PURE__ */ jsxRuntimeExports.jsx(
              "p",
              {
                className: "rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs leading-5 text-red-800",
                role: "alert",
                children: saveError
              }
            ) : null,
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col-reverse gap-3 border-t border-brand-dark/10 pt-5 sm:flex-row sm:items-center sm:justify-between", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs text-brand-dark/65", children: mode === "direct" ? "Sent only over 127.0.0.1, sealed with AES-256-GCM, and cleared immediately." : "Run the command in your terminal, then register & verify it here." }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex shrink-0 justify-end gap-3", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "button",
                  {
                    type: "button",
                    disabled: saving,
                    onClick: handleClose,
                    className: "min-h-11 whitespace-nowrap rounded-lg px-4 py-2.5 text-sm font-semibold text-brand-dark/70 hover:bg-surface-1 disabled:opacity-40",
                    children: "Cancel"
                  }
                ),
                /* @__PURE__ */ jsxRuntimeExports.jsxs(
                  "button",
                  {
                    type: "submit",
                    disabled: !validDraft || saving || mode === "direct" && (!hasValue || existsAlready && !overwrite),
                    className: "inline-flex min-h-11 shrink-0 items-center gap-2 whitespace-nowrap rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-45",
                    children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniLockClosed, { className: "h-4 w-4 shrink-0", "aria-hidden": "true" }),
                      submitLabel
                    ]
                  }
                )
              ] })
            ] })
          ]
        }
      )
    }
  );
}
const HOST_PRESETS = [
  [/^OPENAI_/i, "api.openai.com"],
  [/^ANTHROPIC_/i, "api.anthropic.com"],
  [/^STRIPE_/i, "api.stripe.com"],
  [/^(GITHUB|GH)_/i, "api.github.com"],
  [/^OPENROUTER_/i, "openrouter.ai"],
  [/^SLACK_/i, "slack.com"],
  [/^RESEND_/i, "api.resend.com"],
  [/^DISCORD_/i, "discord.com"],
  [/^CLOUDFLARE_|^CF_/i, "api.cloudflare.com"],
  [/^POSTHOG_/i, "us.i.posthog.com"],
  [/^LINEAR_/i, "api.linear.app"],
  [/^VERCEL_/i, "api.vercel.com"]
];
function suggestHostsForKey(name) {
  const matches = [];
  for (const [pattern, host] of HOST_PRESETS) {
    if (pattern.test(name) && !matches.includes(host)) {
      matches.push(host);
    }
  }
  return matches;
}
function EgressPolicyEditor({
  secretName,
  initialHosts,
  initialAllowDirectEnv,
  saving,
  onSave,
  onCancel
}) {
  const [hosts, setHosts] = reactExports.useState(() => [...initialHosts]);
  const [allowDirectEnv, setAllowDirectEnv] = reactExports.useState(initialAllowDirectEnv);
  const [draft, setDraft] = reactExports.useState("");
  const suggestions = suggestHostsForKey(secretName).filter(
    (h) => !hosts.includes(h)
  );
  const addHost = (raw) => {
    const cleaned = raw.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    if (!cleaned || hosts.includes(cleaned)) {
      setDraft("");
      return;
    }
    setHosts((prev) => [...prev, cleaned]);
    setDraft("");
  };
  return /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "mt-3 rounded-xl border border-brand-blue/25 bg-surface-1/80 p-3.5 text-xs", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start gap-2", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      HiMiniGlobeAlt,
      {
        className: "mt-0.5 h-4 w-4 shrink-0 text-brand-blue",
        "aria-hidden": "true"
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 flex-1 space-y-2.5", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "leading-5 text-brand-dark/80", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-semibold text-brand-dark", children: "Allowed egress hosts:" }),
        " ",
        "only these HTTPS hosts can receive this secret via",
        " ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "hol-guard secrets run" }),
        ". Requests to any other host return ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "403" }),
        "."
      ] }),
      hosts.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex flex-wrap gap-1.5", children: hosts.map((host) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "span",
        {
          className: "inline-flex items-center gap-1 rounded-full border border-brand-blue/30 bg-white px-2.5 py-1 font-mono text-[11px] font-medium text-brand-dark",
          children: [
            host,
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              "button",
              {
                type: "button",
                disabled: saving,
                onClick: () => setHosts((prev) => prev.filter((item) => item !== host)),
                className: "rounded-full p-0.5 text-brand-dark/50 hover:text-red-700",
                "aria-label": `Remove ${host}`,
                children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniXMark, { className: "h-3.5 w-3.5", "aria-hidden": "true" })
              }
            )
          ]
        },
        host
      )) }) : null,
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-2", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "input",
          {
            value: draft,
            disabled: saving,
            onChange: (event) => setDraft(event.target.value),
            onKeyDown: (event) => {
              if (event.key === "Enter") {
                event.preventDefault();
                addHost(draft);
              }
            },
            placeholder: "api.openai.com",
            "aria-label": `Add allowed host for ${secretName}`,
            spellCheck: false,
            className: "min-h-9 min-w-[180px] flex-1 rounded-lg border border-brand-dark/15 bg-white px-2.5 font-mono text-xs text-brand-dark outline-none focus:border-brand-blue"
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "button",
          {
            type: "button",
            disabled: saving || !draft.trim(),
            onClick: () => addHost(draft),
            className: "inline-flex min-h-9 items-center gap-1 rounded-lg border border-brand-dark/15 bg-white px-3 font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-40",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniPlus, { className: "h-3.5 w-3.5", "aria-hidden": "true" }),
              "Add host"
            ]
          }
        )
      ] }),
      suggestions.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-1.5", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-[11px] text-brand-dark/60", children: "Suggested:" }),
        suggestions.map((host) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "button",
          {
            type: "button",
            disabled: saving,
            onClick: () => addHost(host),
            className: "inline-flex min-h-7 items-center gap-1 rounded-full border border-dashed border-brand-blue/40 bg-white px-2.5 font-mono text-[11px] font-medium text-brand-blue hover:bg-brand-blue/[0.05]",
            children: [
              "+ ",
              host
            ]
          },
          host
        ))
      ] }) : null,
      /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex cursor-pointer items-start gap-2 rounded-lg border border-brand-dark/10 bg-white px-2.5 py-2 text-[11px] leading-4 text-brand-dark/75", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "input",
          {
            type: "checkbox",
            checked: allowDirectEnv,
            disabled: saving,
            onChange: (event) => setAllowDirectEnv(event.target.checked),
            className: "mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-brand-dark/30 text-brand-blue focus:ring-brand-blue"
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { className: "font-semibold text-brand-dark", children: "Allow direct env injection" }),
          " ",
          "(only when no egress hosts are listed, e.g. for",
          " ",
          /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "DATABASE_URL" }),
          " with",
          " ",
          /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "--direct-env" }),
          ")."
        ] })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center justify-end gap-2 pt-1", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "button",
          {
            type: "button",
            disabled: saving,
            onClick: onCancel,
            className: "min-h-9 rounded-lg px-3 font-semibold text-brand-dark/70 hover:bg-white disabled:opacity-40",
            children: "Cancel"
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "button",
          {
            type: "button",
            disabled: saving,
            onClick: () => onSave(hosts, allowDirectEnv),
            className: "min-h-9 rounded-lg bg-brand-blue px-3.5 font-semibold text-white hover:bg-brand-dark disabled:opacity-45",
            children: saving ? "Saving…" : "Save hosts"
          }
        )
      ] })
    ] })
  ] }) });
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
  savingPolicyId,
  onRefresh,
  onOpenImport,
  onVerify,
  onDelete,
  onUpdatePolicy
}) {
  const [query, setQuery] = reactExports.useState("");
  const [scopeFilter, setScopeFilter] = reactExports.useState("all");
  const [copiedId, setCopiedId] = reactExports.useState(null);
  const [confirmDeleteId, setConfirmDeleteId] = reactExports.useState(null);
  const [editingPolicyId, setEditingPolicyId] = reactExports.useState(null);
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
                    /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "mt-1.5 block max-w-full truncate rounded-md bg-surface-1 px-2 py-1 font-mono text-[11px] text-brand-dark/75", children: item.reference }),
                    item.allowed_hosts && item.allowed_hosts.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-1.5 flex flex-wrap items-center gap-1.5", children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-[11px] font-medium text-brand-dark/60", children: "Allowed egress:" }),
                      item.allowed_hosts.map((host) => /* @__PURE__ */ jsxRuntimeExports.jsx(
                        "span",
                        {
                          className: "rounded-full border border-brand-blue/25 bg-brand-blue/[0.05] px-2 py-0.5 font-mono text-[11px] text-brand-dark",
                          children: host
                        },
                        host
                      ))
                    ] }) : null,
                    editingPolicyId === item.id ? /* @__PURE__ */ jsxRuntimeExports.jsx(
                      EgressPolicyEditor,
                      {
                        secretName: item.name,
                        initialHosts: item.allowed_hosts ?? [],
                        initialAllowDirectEnv: Boolean(item.allow_direct_env),
                        saving: savingPolicyId === item.id,
                        onCancel: () => setEditingPolicyId(null),
                        onSave: async (nextHosts, allowDirectEnv) => {
                          const ok = await onUpdatePolicy(
                            item,
                            nextHosts,
                            allowDirectEnv
                          );
                          if (ok) setEditingPolicyId(null);
                        }
                      }
                    ) : null
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-2", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsxs(
                      "button",
                      {
                        type: "button",
                        onClick: () => setEditingPolicyId(
                          (cur) => cur === item.id ? null : item.id
                        ),
                        className: "inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1",
                        children: [
                          /* @__PURE__ */ jsxRuntimeExports.jsx(
                            HiMiniGlobeAlt,
                            {
                              className: "h-4 w-4 text-brand-blue",
                              "aria-hidden": "true"
                            }
                          ),
                          "Egress"
                        ]
                      }
                    ),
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
        ] }) : /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col items-start gap-4 p-5 sm:flex-row sm:items-center sm:gap-5 sm:p-8", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-dashed border-brand-dark/25 bg-surface-1 text-brand-blue", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniKey, { className: "h-6 w-6", "aria-hidden": "true" }) }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 flex-1", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "text-base font-semibold text-brand-dark", children: "No keys in Vault yet." }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 max-w-[68ch] text-sm leading-6 text-brand-dark/75", children: [
              "Import a project ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
              " file to seal its keys into ",
              storeName,
              " in seconds."
            ] })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs(
            "button",
            {
              type: "button",
              onClick: onOpenImport,
              className: "inline-flex min-h-11 shrink-0 items-center gap-2 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark",
              children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowUpTray, { className: "h-4 w-4", "aria-hidden": "true" }),
                "Import .env file"
              ]
            }
          )
        ] })
      ]
    }
  );
}
function SecurityBoundaryFigure({
  backend,
  backendAvailable
}) {
  const storeName = backendDisplayName(backend);
  const storeLive = backendAvailable === true;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("figure", { "aria-labelledby": "vault-boundary-caption", className: "space-y-3", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "relative rounded-2xl border border-brand-dark/20 bg-white p-4 pt-6 sm:p-5 sm:pt-6", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "absolute -top-2.5 left-4 bg-white px-2 text-xs font-semibold text-brand-dark", children: "Your device · 127.0.0.1 loopback only" }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-3 md:grid-cols-[1fr_auto_1fr_auto_1fr] md:items-center", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-brand-dark/10 bg-surface-1 p-3.5", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "inline-flex items-center gap-2 text-sm font-semibold text-brand-dark", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              HiMiniDocumentText,
              {
                className: "h-4 w-4 text-brand-dark/75",
                "aria-hidden": "true"
              }
            ),
            "Project .env on disk"
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs leading-5 text-brand-dark/75", children: "Read directly by the local daemon. Only key names and byte sizes preview in this browser." })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "hidden items-center md:flex", "aria-hidden": "true", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "h-0.5 w-6 bg-brand-blue" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "h-0 w-0 border-y-[5px] border-l-[8px] border-y-transparent border-l-brand-blue" })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-brand-blue/50 bg-brand-blue/[0.04] p-3.5", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "inline-flex items-center gap-2 text-sm font-semibold text-brand-dark", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              HiMiniShieldCheck,
              {
                className: "h-4 w-4 text-brand-blue",
                "aria-hidden": "true"
              }
            ),
            "Guard Rust daemon"
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs leading-5 text-brand-dark/75", children: "Verifies file digest, seals AES-256-GCM envelopes, and zeroizes RAM immediately." })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "hidden items-center md:flex", "aria-hidden": "true", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "h-0.5 w-6 bg-brand-blue" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "h-0 w-0 border-y-[5px] border-l-[8px] border-y-transparent border-l-brand-blue" })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-brand-dark/10 bg-surface-1 p-3.5", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "inline-flex items-center gap-2 text-sm font-semibold text-brand-dark", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              HiMiniLockClosed,
              {
                className: "h-4 w-4 text-brand-dark/75",
                "aria-hidden": "true"
              }
            ),
            storeName
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs leading-5 text-brand-dark/75", children: storeLive ? "Ready on this device. Writes verify on read-back; fails closed if locked." : backendAvailable === false ? "Locked or unavailable — Guard refuses writes rather than falling back to plaintext." : "OS-protected store. Fails closed if locked or unavailable." })
        ] })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-4 flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-dashed border-brand-dark/20 pt-3 text-xs text-brand-dark/70", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex items-center gap-1 font-semibold text-brand-dark", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            HiMiniXMark,
            {
              className: "h-3.5 w-3.5 text-brand-dark/50",
              "aria-hidden": "true"
            }
          ),
          "Never exposed to:"
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "coding agents & transcripts" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "·" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "approval receipts" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "·" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "browser storage" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "·" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "hol.org or telemetry" })
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "figcaption",
      {
        id: "vault-boundary-caption",
        className: "text-xs leading-5 text-brand-dark/65",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-semibold text-brand-dark", children: "Fig. 1" }),
          " Local-only custody boundary into ",
          storeName,
          ". Hosted origins are blocked at the daemon edge and every Vault response sets",
          " ",
          /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "Cache-Control: no-store" }),
          "."
        ]
      }
    )
  ] });
}
function VaultEducation({
  backend,
  backendAvailable
}) {
  const storeName = backendDisplayName(backend);
  return /* @__PURE__ */ jsxRuntimeExports.jsx(
    "section",
    {
      "aria-labelledby": "vault-education-summary",
      className: "rounded-2xl border border-brand-dark/10 bg-white",
      children: /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { className: "group", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "summary",
          {
            id: "vault-education-summary",
            className: "flex min-h-11 cursor-pointer list-none items-center justify-between gap-4 rounded-2xl px-5 py-4 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 focus-visible:ring-offset-2 sm:px-7 [&::-webkit-details-marker]:hidden",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "min-w-0", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "block text-base font-semibold tracking-tight text-brand-dark", children: "How Vault works at the hook level" }),
                /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "mt-0.5 block text-xs leading-5 text-brand-dark/65", children: "Why move keys out of .env, what Guard hooks enforce on every agent tool call, and the local custody boundary." })
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                HiMiniChevronDown,
                {
                  className: "h-5 w-5 shrink-0 text-brand-dark/50 transition-transform duration-200 group-open:rotate-180",
                  "aria-hidden": "true"
                }
              )
            ]
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-6 border-t border-brand-dark/10 px-5 pb-6 pt-6 sm:px-7", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-4 md:grid-cols-3", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-1.5", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "inline-flex items-center gap-2 text-sm font-semibold text-brand-dark", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  HiMiniLockClosed,
                  {
                    className: "h-4 w-4 text-brand-blue",
                    "aria-hidden": "true"
                  }
                ),
                "1. Remove plaintext from repos"
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-xs leading-5 text-brand-dark/75", children: [
                "Coding agents scan project folders, shell output, and pasted context. Sealing keys into ",
                storeName,
                " lets you replace raw secrets on disk with value-free",
                " ",
                /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env.guard" }),
                " references."
              ] })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-1.5", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "inline-flex items-center gap-2 text-sm font-semibold text-brand-dark", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  HiMiniShieldCheck,
                  {
                    className: "h-4 w-4 text-brand-blue",
                    "aria-hidden": "true"
                  }
                ),
                "2. Enforced on every PreToolUse hook"
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-xs leading-5 text-brand-dark/75", children: [
                "Before an agent reads a ",
                /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
                " ",
                "file, dumps ",
                /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "env" }),
                "/",
                /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "printenv" }),
                ", or passes a credential in a command, Guard intercepts the hook for your approval. Receipts log only opaque",
                " ",
                /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "guard-secret://" }),
                " handles and SHA-256 digests."
              ] })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-1.5", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "inline-flex items-center gap-2 text-sm font-semibold text-brand-dark", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  HiMiniKey,
                  {
                    className: "h-4 w-4 text-brand-blue",
                    "aria-hidden": "true"
                  }
                ),
                "3. Brokered egress & redaction"
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-xs leading-5 text-brand-dark/75", children: [
                "Run commands with",
                " ",
                /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "hol-guard secrets run --env-file .env.guard -- …" }),
                ". Children receive opaque",
                " ",
                /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "gvt_" }),
                " placeholders swapped in Rust only for each secret's allowlisted HTTPS hosts — undeclared hosts return ",
                /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: "403" }),
                ", and reflected output is redacted."
              ] })
            ] })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            SecurityBoundaryFigure,
            {
              backend,
              backendAvailable
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start gap-3 rounded-xl bg-surface-1 px-4 py-3 text-xs leading-5 text-brand-dark/75", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              HiMiniCheckCircle,
              {
                className: "mt-0.5 h-4 w-4 shrink-0 text-brand-blue",
                "aria-hidden": "true"
              }
            ),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-semibold text-brand-dark", children: "After importing:" }),
              " ",
              "scrub plaintext values from your project's",
              " ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono text-brand-dark", children: ".env" }),
              " file so agents working in that folder cannot read the old copy."
            ] })
          ] })
        ] })
      ] })
    }
  );
}
function VaultWorkspace({ onNavigate: _onNavigate }) {
  const [references, setReferences] = reactExports.useState([]);
  const [backend, setBackend] = reactExports.useState("unavailable");
  const [backendAvailable, setBackendAvailable] = reactExports.useState(
    null
  );
  const guardReturns = useGuardReturnCount();
  const guardAwayNoticeShown = useGuardAwayNoticeShown();
  const answerOrderRef = reactExports.useRef(createAnswerOrder());
  const [reloads, setReloads] = reactExports.useState(0);
  const [loading, setLoading] = reactExports.useState(true);
  const [loadError, setLoadError] = reactExports.useState(null);
  const [actionError, setActionError] = reactExports.useState(null);
  const [importOpen, setImportOpen] = reactExports.useState(false);
  const [manualOpen, setManualOpen] = reactExports.useState(false);
  const [verifyStates, setVerifyStates] = reactExports.useState({});
  const [deletingId, setDeletingId] = reactExports.useState(null);
  const [savingPolicyId, setSavingPolicyId] = reactExports.useState(null);
  const importTriggerRef = reactExports.useRef(null);
  const openerRef = reactExports.useRef(null);
  const applyChange = reactExports.useCallback((next) => {
    answerOrderRef.current.begin()();
    setReferences(next);
  }, []);
  const refresh = reactExports.useCallback(() => {
    setLoading(true);
    setReloads((value) => value + 1);
  }, []);
  reactExports.useEffect(() => keepLoading({
    load: fetchVaultReferences,
    order: answerOrderRef.current,
    onLoaded: (data) => {
      setReferences(data.references);
      setBackend(data.backend);
      setBackendAvailable(data.backend_available);
      setLoading(false);
    },
    onFailing: (reason) => {
      setLoadError(reason);
      if (reason === null) return;
      setBackendAvailable(null);
      setLoading(false);
    }
  }), [guardReturns, reloads]);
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
      applyChange(answer.references);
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
  const handleUpdatePolicy = async (item, allowedHosts, allowDirectEnv) => {
    setActionError(null);
    setSavingPolicyId(item.id);
    try {
      const answer = await updateVaultReferencePolicy(
        item.reference,
        allowedHosts,
        allowDirectEnv
      );
      applyChange(answer.references);
      return true;
    } catch (error) {
      setActionError(
        error instanceof VaultApiError ? error.message : "Guard could not save the allowed egress hosts for this secret."
      );
      return false;
    } finally {
      setSavingPolicyId(null);
    }
  };
  const storeName = backendDisplayName(backend);
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 space-y-8 pb-12", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      WorkspacePageHeader,
      {
        title: "Vault",
        description: "Seal API keys into your computer's keychain. Agents work with value-free references, never the keys."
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
            " so every key stays sealed on your device."
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap gap-3", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs(
              "button",
              {
                ref: importTriggerRef,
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
        loadError: guardAwayNoticeShown || loadError === null ? null : `${loadError} This page keeps trying on its own.`,
        actionError,
        verifyStates,
        deletingId,
        savingPolicyId,
        onRefresh: refresh,
        onOpenImport: openImport,
        onVerify: (item) => void handleVerify(item),
        onDelete: (item) => void handleDelete(item),
        onUpdatePolicy: handleUpdatePolicy
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsx(VaultEducation, { backend, backendAvailable }),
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
        onImported: applyChange
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      ManualReferenceDialog,
      {
        open: manualOpen,
        backend,
        existingReferences: references,
        onClose: () => {
          setManualOpen(false);
          restoreFocus();
        },
        onRegistered: applyChange
      }
    )
  ] });
}
export {
  VaultWorkspace
};
