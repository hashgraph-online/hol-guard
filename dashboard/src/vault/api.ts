import { fetchWithGuardAuth } from "../guard-api";
import { isGuardDemoMode } from "../guard-demo";
import {
  chunkImportEntries,
  chunkPathCommitKeys,
  extractPartialImport,
  friendlyErrorMessage,
  MAX_CHUNK_ENTRIES,
  MAX_CHUNK_JSON_BYTES,
  MAX_PATH_COMMIT_CHUNK_KEYS,
  readCandidates,
  readErrorCode,
  readErrorDetail,
  type VaultImportEntryInput,
} from "./api-helpers";
import type {
  VaultBrowseEnvFile,
  VaultBrowseResponse,
  VaultDeleteResponse,
  VaultImportResponse,
  VaultImportResultItem,
  VaultListResponse,
  VaultNativePickResponse,
  VaultPathPreviewResponse,
  VaultReferenceRecord,
  VaultVerifyResponse,
  VaultVerifyState,
} from "./types";

export {
  chunkImportEntries,
  chunkPathCommitKeys,
  MAX_CHUNK_ENTRIES,
  MAX_CHUNK_JSON_BYTES,
  MAX_PATH_COMMIT_CHUNK_KEYS,
  type VaultImportEntryInput,
};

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

async function vaultRequest<T>(
  path: string,
  body?: unknown,
  signal?: AbortSignal,
  timeoutMs = 30_000,
): Promise<T> {
  assertLocalVaultOrigin();
  const timeout = AbortSignal.timeout(timeoutMs);
  const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let response: Response;
  try {
    response = await fetchWithGuardAuth(path, {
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
  } catch (error) {
    if (timeout.aborted && !signal?.aborted) {
      throw new VaultApiError(
        "vault_request_timeout",
        "The local Guard daemon took too long to respond (your OS keychain may be waiting for unlock or permission). Check macOS Keychain prompts, refresh Vault, and retry.",
      );
    }
    throw error;
  }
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

export async function runChunkedImport<TChunk>(options: {
  scope: string;
  chunks: ReadonlyArray<ReadonlyArray<TChunk>>;
  totalCount: number;
  sendChunk: (chunk: ReadonlyArray<TChunk>) => Promise<VaultImportResponse>;
  onProgress?: (completed: number, total: number) => void;
}): Promise<VaultImportResponse> {
  let importedCount = 0;
  let overwrittenCount = 0;
  let skippedCount = 0;
  let failedCount = 0;
  let backend: VaultImportResponse["backend"] = "unavailable";
  let references: VaultReferenceRecord[] = [];
  const results: VaultImportResultItem[] = [];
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
      const notAttempted = options.chunks
        .slice(i + 1)
        .reduce((sum, rest) => sum + rest.length, 0);
      const isUnconfirmedError =
        !(error instanceof VaultApiError) ||
        error.code === "vault_request_timeout";
      const unconfirmed =
        chunkPartial === undefined && isUnconfirmedError ? chunk.length : 0;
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

export function fetchVaultReferences(
  signal?: AbortSignal,
): Promise<VaultListResponse> {
  return vaultRequest<VaultListResponse>(
    "/v1/vault/references",
    undefined,
    signal,
  );
}

export function pickVaultNativePath(
  mode: "file" | "folder",
  startPath = "",
  signal?: AbortSignal,
): Promise<VaultNativePickResponse> {
  return vaultRequest<VaultNativePickResponse>(
    "/v1/vault/pick-native",
    startPath ? { mode, start_path: startPath } : { mode },
    signal,
    165_000,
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
  onProgress?: (completed: number, total: number) => void;
  signal?: AbortSignal;
}): Promise<VaultImportResponse> {
  const chunks = chunkPathCommitKeys(options.keys);
  return runChunkedImport({
    scope: options.scope,
    chunks,
    totalCount: options.keys.length,
    onProgress: options.onProgress,
    sendChunk: (keyChunk) =>
      vaultRequest<VaultImportResponse>(
        "/v1/vault/import-env-commit",
        {
          path: options.path,
          content_digest: options.contentDigest,
          scope: options.scope,
          keys: keyChunk,
          overwrite: options.overwrite,
        },
        options.signal,
        60_000,
      ),
  });
}

export function importVaultEnvEntries(options: {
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
  return runChunkedImport({
    scope: options.scope,
    chunks,
    totalCount: options.entries.length,
    onProgress: options.onProgress,
    sendChunk: (chunk) =>
      vaultRequest<VaultImportResponse>(
        "/v1/vault/import-env",
        {
          scope: options.scope,
          overwrite: options.overwrite,
          entries: chunk,
        },
        options.signal,
        60_000,
      ),
  });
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

export function updateVaultReferencePolicy(
  reference: string,
  allowedHosts: ReadonlyArray<string>,
  allowDirectEnv?: boolean,
  signal?: AbortSignal,
): Promise<{
  ok: true;
  backend: VaultListResponse["backend"];
  record: VaultReferenceRecord;
  references: VaultReferenceRecord[];
}> {
  return vaultRequest(
    "/v1/vault/references/policy",
    {
      reference,
      allowed_hosts: allowedHosts,
      ...(allowDirectEnv !== undefined
        ? { allow_direct_env: allowDirectEnv }
        : {}),
    },
    signal,
  );
}
