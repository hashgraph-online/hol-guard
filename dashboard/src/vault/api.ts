import { fetchWithGuardAuth } from "../guard-api";
import { isGuardDemoMode } from "../guard-demo";
import { utf8ByteLength } from "./env-parser";
import type {
  VaultBrowseEnvFile,
  VaultBrowseResponse,
  VaultDeleteResponse,
  VaultImportResponse,
  VaultImportResultItem,
  VaultListResponse,
  VaultPathPreviewResponse,
  VaultReferenceRecord,
  VaultVerifyResponse,
  VaultVerifyState,
} from "./types";

/**
 * Keep every `/v1/vault/import-env` POST strictly below the daemon edge's
 * 64 KiB body limit so secret payloads are always consumed directly in Rust
 * memory and never relayed.
 */
export const MAX_CHUNK_JSON_BYTES = 44 * 1024;
export const MAX_CHUNK_ENTRIES = 25;

export class VaultApiError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status?: number,
    public readonly partialResult?: VaultImportResponse,
    public readonly candidates?: VaultBrowseEnvFile[],
  ) {
    super(message);
    this.name = "VaultApiError";
  }
}

export type VaultImportEntryInput = {
  name: string;
  field: string;
  value: string;
};

function isLoopbackHost(hostname: string): boolean {
  return (
    hostname === "127.0.0.1" ||
    hostname === "localhost" ||
    hostname === "::1" ||
    hostname === "[::1]"
  );
}

function assertLocalVaultOrigin(): void {
  if (isGuardDemoMode()) {
    throw new VaultApiError(
      "demo_unavailable",
      "Vault storage requires a local HOL Guard installation.",
    );
  }
  if (
    typeof window !== "undefined" &&
    window.location?.hostname &&
    !isLoopbackHost(window.location.hostname)
  ) {
    throw new VaultApiError(
      "hosted_origin_blocked",
      "For your security, Vault .env import is only available on the local loopback dashboard (127.0.0.1).",
    );
  }
}

function readErrorCode(body: unknown, fallback: string): string {
  if (
    body !== null &&
    typeof body === "object" &&
    "error" in body &&
    typeof body.error === "string" &&
    /^[a-z0-9_]{1,120}$/.test(body.error)
  ) {
    return body.error;
  }
  return fallback;
}

function readErrorDetail(body: unknown): string | null {
  if (
    body !== null &&
    typeof body === "object" &&
    "detail" in body &&
    typeof body.detail === "string" &&
    body.detail.trim().length > 0 &&
    body.detail.length <= 280
  ) {
    return body.detail.trim();
  }
  return null;
}

function readCandidates(body: unknown): VaultBrowseEnvFile[] | undefined {
  if (
    body === null ||
    typeof body !== "object" ||
    !("candidates" in body) ||
    !Array.isArray(body.candidates)
  ) {
    return undefined;
  }
  const valid = body.candidates.filter(
    (item): item is VaultBrowseEnvFile =>
      item !== null &&
      typeof item === "object" &&
      typeof (item as VaultBrowseEnvFile).name === "string" &&
      typeof (item as VaultBrowseEnvFile).path === "string" &&
      typeof (item as VaultBrowseEnvFile).byte_len === "number",
  );
  return valid.length > 0 ? valid : undefined;
}

function friendlyErrorMessage(
  code: string,
  status: number,
  detail: string | null,
): string {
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
      return (
        detail ??
        "Guard could not read a .env file at that path. Choose a folder containing a .env file or enter the full path."
      );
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
    default:
      if (status === 404) {
        return "Your local Guard daemon does not expose this Vault route yet. Update or restart HOL Guard to enable native .env import.";
      }
      return "Guard could not complete the Vault request. Check that your local Guard daemon is running and try again.";
  }
}

function extractPartialImport(
  parsed: unknown,
): VaultImportResponse | undefined {
  if (parsed === null || typeof parsed !== "object") return undefined;
  const record = parsed as Record<string, unknown>;
  const importedCount =
    typeof record.imported_count === "number" ? record.imported_count : 0;
  const overwrittenCount =
    typeof record.overwritten_count === "number" ? record.overwritten_count : 0;
  const skippedCount =
    typeof record.skipped_count === "number" ? record.skipped_count : 0;
  const failedCount =
    typeof record.failed_count === "number" ? record.failed_count : 0;
  if (importedCount + overwrittenCount + skippedCount === 0) return undefined;
  const results = Array.isArray(record.results)
    ? (record.results as VaultImportResultItem[])
    : [];
  const references = Array.isArray(record.references)
    ? (record.references as VaultReferenceRecord[])
    : [];
  const backend =
    typeof record.backend === "string"
      ? (record.backend as VaultImportResponse["backend"])
      : "unavailable";
  return {
    ok: true,
    backend,
    scope: typeof record.scope === "string" ? record.scope : "default",
    imported_count: importedCount,
    overwritten_count: overwrittenCount,
    skipped_count: skippedCount,
    failed_count: failedCount,
    results,
    references,
  };
}

async function vaultRequest<T>(
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  assertLocalVaultOrigin();
  const timeout = AbortSignal.timeout(20_000);
  const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
  const response = await fetchWithGuardAuth(path, {
    cache: "no-store",
    signal: requestSignal,
    ...(body !== undefined
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }
      : {}),
  });
  const parsed: unknown = await response.json().catch(() => null);
  if (response.ok && parsed !== null && typeof parsed === "object") {
    return parsed as T;
  }
  const code = readErrorCode(parsed, "vault_request_failed");
  const detail = readErrorDetail(parsed);
  let message = friendlyErrorMessage(code, response.status, detail);
  const partialResult = extractPartialImport(parsed);
  const candidates = readCandidates(parsed);
  if (
    parsed !== null &&
    typeof parsed === "object" &&
    "index_save_failed" in parsed &&
    parsed.index_save_failed === true &&
    partialResult
  ) {
    const sealed =
      partialResult.imported_count + partialResult.overwritten_count;
    if (sealed > 0) {
      message = `${sealed} secret${sealed === 1 ? "" : "s"} were sealed in your OS keychain, but Guard could not update the local reference index file. Check permissions on your Guard home folder and refresh.`;
    }
  }
  throw new VaultApiError(
    code,
    message,
    response.status,
    partialResult,
    candidates,
  );
}

export function chunkImportEntries(
  scope: string,
  overwrite: boolean,
  entries: ReadonlyArray<VaultImportEntryInput>,
): VaultImportEntryInput[][] {
  const chunks: VaultImportEntryInput[][] = [];
  let current: VaultImportEntryInput[] = [];
  const baseOverhead = utf8ByteLength(
    JSON.stringify({ scope, overwrite, entries: [] }),
  );
  let currentBytes = baseOverhead;

  for (const entry of entries) {
    const entryBytes = utf8ByteLength(JSON.stringify(entry)) + 1;
    if (
      current.length > 0 &&
      (current.length >= MAX_CHUNK_ENTRIES ||
        currentBytes + entryBytes > MAX_CHUNK_JSON_BYTES)
    ) {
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

export function fetchVaultReferences(
  signal?: AbortSignal,
): Promise<VaultListResponse> {
  return vaultRequest<VaultListResponse>(
    "/v1/vault/references",
    undefined,
    signal,
  );
}

export function browseVaultEnvDir(
  path = "",
  query = "",
  signal?: AbortSignal,
): Promise<VaultBrowseResponse> {
  return vaultRequest<VaultBrowseResponse>(
    "/v1/vault/browse-env",
    query ? { path, query } : { path },
    signal,
  );
}

export function previewVaultEnvPath(
  path: string,
  signal?: AbortSignal,
): Promise<VaultPathPreviewResponse> {
  return vaultRequest<VaultPathPreviewResponse>(
    "/v1/vault/import-env-preview",
    { path },
    signal,
  );
}

export function commitVaultEnvPath(options: {
  path: string;
  contentDigest: string;
  scope: string;
  keys: ReadonlyArray<string>;
  overwrite: boolean;
  signal?: AbortSignal;
}): Promise<VaultImportResponse> {
  return vaultRequest<VaultImportResponse>(
    "/v1/vault/import-env-commit",
    {
      path: options.path,
      content_digest: options.contentDigest,
      scope: options.scope,
      keys: options.keys,
      overwrite: options.overwrite,
    },
    options.signal,
  );
}

export async function importVaultEnvEntries(options: {
  scope: string;
  overwrite: boolean;
  entries: ReadonlyArray<VaultImportEntryInput>;
  onProgress?: (completed: number, total: number) => void;
  signal?: AbortSignal;
}): Promise<VaultImportResponse> {
  const chunks = chunkImportEntries(
    options.scope,
    options.overwrite,
    options.entries,
  );
  let importedCount = 0;
  let overwrittenCount = 0;
  let skippedCount = 0;
  let failedCount = 0;
  let backend: VaultImportResponse["backend"] = "unavailable";
  let references: VaultReferenceRecord[] = [];
  const results: VaultImportResultItem[] = [];
  let completed = 0;

  for (let chunkIndex = 0; chunkIndex < chunks.length; chunkIndex += 1) {
    const chunk = chunks[chunkIndex];
    try {
      const answer = await vaultRequest<VaultImportResponse>(
        "/v1/vault/import-env",
        {
          scope: options.scope,
          overwrite: options.overwrite,
          entries: chunk,
        },
        options.signal,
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
      const chunkPartial =
        error instanceof VaultApiError ? error.partialResult : undefined;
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
      const notAttempted = chunks
        .slice(chunkIndex + 1)
        .reduce((sum, rest) => sum + rest.length, 0);
      const unconfirmed =
        chunkPartial === undefined && !(error instanceof VaultApiError)
          ? chunk.length
          : 0;
      if (committed > 0 || chunkPartial !== undefined) {
        const code =
          error instanceof VaultApiError ? error.code : "vault_transport_error";
        const detail =
          error instanceof VaultApiError
            ? error.message
            : "Connection to the local Guard daemon was interrupted.";
        const status =
          error instanceof VaultApiError ? error.status : undefined;
        const summaryParts = [
          `Sealed ${committed} secret${committed === 1 ? "" : "s"}`,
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
            references,
          },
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
    references,
  };
}

export function registerVaultReference(
  payload: {
    scope: string;
    name: string;
    field: string;
    source?: "manual" | "cli";
  },
  signal?: AbortSignal,
): Promise<{
  ok: true;
  backend: VaultListResponse["backend"];
  state?: VaultVerifyState;
  record: VaultReferenceRecord;
  references: VaultReferenceRecord[];
}> {
  return vaultRequest("/v1/vault/references/register", payload, signal);
}

export function deleteVaultReference(
  reference: string,
  signal?: AbortSignal,
): Promise<VaultDeleteResponse> {
  return vaultRequest<VaultDeleteResponse>(
    "/v1/vault/references/delete",
    { reference },
    signal,
  );
}

export function verifyVaultReference(
  reference: string,
  signal?: AbortSignal,
): Promise<VaultVerifyResponse> {
  return vaultRequest<VaultVerifyResponse>(
    "/v1/vault/references/verify",
    { reference },
    signal,
  );
}
