export type VaultBackendId =
  | "macos-keychain"
  | "windows-credential-manager"
  | "linux-secret-service"
  | "unavailable";

export type VaultReferenceSource = "env-import" | "manual" | "cli";

export type VaultReferenceRecord = {
  id: string;
  scope: string;
  name: string;
  field: string;
  reference: string;
  reference_digest: string;
  source: VaultReferenceSource;
  created_at: string;
  updated_at: string;
  allowed_hosts?: string[];
  allow_direct_env?: boolean;
};

export type VaultListResponse = {
  ok: true;
  backend: VaultBackendId;
  backend_available: boolean;
  references: VaultReferenceRecord[];
};

export type VaultImportItemStatus =
  | "imported"
  | "overwritten"
  | "skipped_existing"
  | "error";

export type VaultImportResultItem = {
  name: string;
  field: string;
  reference: string;
  reference_digest: string;
  status: VaultImportItemStatus;
  error_code?: string;
};

export type VaultImportResponse = {
  ok: true;
  backend: VaultBackendId;
  scope: string;
  imported_count: number;
  overwritten_count: number;
  skipped_count: number;
  failed_count: number;
  results: VaultImportResultItem[];
  references: VaultReferenceRecord[];
};

export type VaultDeleteResponse = {
  ok: true;
  reference: string;
  reference_digest: string;
  deleted: boolean;
  verified_absent: boolean;
  references: VaultReferenceRecord[];
};

export type VaultVerifyState = "available" | "missing" | "unavailable";

export type VaultVerifyResponse = {
  ok: true;
  backend: VaultBackendId;
  reference: string;
  reference_digest: string;
  state: VaultVerifyState;
};

export type VaultBrowseEnvFile = {
  name: string;
  path: string;
  byte_len: number;
};

export type VaultBrowseDirectory = {
  name: string;
  path: string;
  has_env: boolean;
};

export type VaultBrowseResponse = {
  ok: true;
  current_path: string;
  parent_path: string | null;
  home_path: string | null;
  suggested_scope: string;
  env_files: VaultBrowseEnvFile[];
  env_files_truncated?: boolean;
  directories: VaultBrowseDirectory[];
  total_directories?: number;
  directories_truncated?: boolean;
};

export type VaultNativePickResponse =
  | { ok: true; cancelled: true; kind: "file" | "folder" }
  | { ok: true; cancelled: false; kind: "file" | "folder"; path: string };

export type VaultPathPreviewRow = {
  id: string;
  line: number;
  raw_key: string;
  normalized_name: string;
  value_byte_length: number;
  status: ParsedEnvRowStatus;
  reason?: string;
};

export type VaultPathPreviewResponse = {
  ok: true;
  file_path: string;
  file_name: string;
  file_byte_length: number;
  total_lines: number;
  file_digest: string;
  suggested_scope: string;
  rows: VaultPathPreviewRow[];
  valid_count: number;
  duplicate_count: number;
  skipped_count: number;
  error_count: number;
};

export type ParsedEnvRowStatus =
  | "valid"
  | "empty"
  | "invalid_key"
  | "invalid_syntax"
  | "oversized"
  | "control_chars"
  | "duplicate";

/** Metadata-only representation of one parsed `.env` line — never holds secret bytes. */
export type ParsedEnvRow = {
  id: string;
  line: number;
  rawKey: string;
  normalizedName: string;
  valueByteLength: number;
  status: ParsedEnvRowStatus;
  reason?: string;
};

export type ParsedEnvSummary = {
  fileName: string;
  fileByteLength: number;
  totalLines: number;
  rows: ParsedEnvRow[];
  validCount: number;
  duplicateCount: number;
  skippedCount: number;
  errorCount: number;
  truncated: boolean;
};

export function backendDisplayName(backend: VaultBackendId): string {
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
