import { utf8ByteLength } from "./env-parser";
import type {
  VaultBrowseEnvFile,
  VaultImportResponse,
  VaultImportResultItem,
  VaultReferenceRecord,
} from "./types";

/**
 * Keep every `/v1/vault/import-env` POST strictly below the daemon edge's
 * 64 KiB body limit so secret payloads are always consumed directly in Rust
 * memory and never relayed.
 */
export const MAX_CHUNK_JSON_BYTES = 44 * 1024;
export const MAX_CHUNK_ENTRIES = 25;

/**
 * Keep each `/v1/vault/import-env-commit` batch small so OS keychain writes
 * (multiple Keychain operations per key) complete quickly with live progress
 * updates instead of timing out on large `.env` files.
 */
export const MAX_PATH_COMMIT_CHUNK_KEYS = 12;

export type VaultImportEntryInput = {
  name: string;
  field: string;
  value: string;
};

export function readErrorCode(body: unknown, fallback: string): string {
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

export function readErrorDetail(body: unknown): string | null {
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

export function readCandidates(
  body: unknown,
): VaultBrowseEnvFile[] | undefined {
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

export function friendlyErrorMessage(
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
    case "native_picker_busy":
    case "native_picker_timeout":
    case "native_picker_unavailable":
    case "native_picker_failed":
      return (
        detail ??
        "Guard could not open the system file selector. Use the folder browser or enter the path directly."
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

export function extractPartialImport(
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

export function chunkPathCommitKeys(
  keys: ReadonlyArray<string>,
  chunkSize = MAX_PATH_COMMIT_CHUNK_KEYS,
): string[][] {
  const size = Math.max(1, chunkSize);
  const chunks: string[][] = [];
  for (let i = 0; i < keys.length; i += size) {
    chunks.push(keys.slice(i, i + size));
  }
  return chunks;
}
