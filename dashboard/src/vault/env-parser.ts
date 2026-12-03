import type { ParsedEnvRow, ParsedEnvSummary } from "./types";

export const MAX_ENV_FILE_BYTES = 512 * 1024;
export const MAX_SECRET_VALUE_BYTES = 16 * 1024;
export const MAX_ENV_ROWS = 500;

const SEGMENT_PATTERN = /^[A-Za-z0-9._-]+$/;
const ENCODER = new TextEncoder();

export function utf8ByteLength(value: string): number {
  return ENCODER.encode(value).length;
}

export function isValidVaultSegment(value: string, allowLatest = true): boolean {
  return (
    value.length > 0 &&
    utf8ByteLength(value) <= 63 &&
    value !== "." &&
    value !== ".." &&
    SEGMENT_PATTERN.test(value) &&
    (allowLatest || value !== "latest")
  );
}

export function encodeVaultSegment(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*~]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

export function buildNativeReference(
  scope: string,
  name: string,
  field = "value",
): string {
  return `guard-secret://native/${encodeVaultSegment(scope)}/${encodeVaultSegment(name)}#${encodeVaultSegment(field)}`;
}

function hasControlChars(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

function unescapeDoubleQuoted(raw: string): string {
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    if (raw[i] === "\\" && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === "n") {
        out += "\n";
        i += 1;
        continue;
      }
      if (next === "r") {
        out += "\r";
        i += 1;
        continue;
      }
      if (next === "t") {
        out += "\t";
        i += 1;
        continue;
      }
      if (next === '"' || next === "\\" || next === "$") {
        out += next;
        i += 1;
        continue;
      }
    }
    out += raw[i];
  }
  return out;
}

function stripInlineComment(value: string): string {
  for (let i = 0; i < value.length; i += 1) {
    if (value[i] === "#" && (i === 0 || /\s/.test(value[i - 1]))) {
      return value.slice(0, i).trimEnd();
    }
  }
  return value.trimEnd();
}

function parseRawValue(rawRight: string): { value: string; unclosedQuote: boolean } {
  const trimmedStart = rawRight.trimStart();
  if (!trimmedStart) {
    return { value: "", unclosedQuote: false };
  }
  const first = trimmedStart[0];
  if (first === '"' || first === "'") {
    let end = -1;
    for (let i = 1; i < trimmedStart.length; i += 1) {
      if (first === '"' && trimmedStart[i] === "\\") {
        i += 1;
        continue;
      }
      if (trimmedStart[i] === first) {
        end = i;
        break;
      }
    }
    if (end === -1) {
      return { value: trimmedStart.slice(1), unclosedQuote: true };
    }
    const inner = trimmedStart.slice(1, end);
    return {
      value: first === '"' ? unescapeDoubleQuoted(inner) : inner,
      unclosedQuote: false,
    };
  }
  return { value: stripInlineComment(trimmedStart), unclosedQuote: false };
}

export type ParsedEnvBundle = {
  /** Safe metadata-only summary for React state and UI rendering. */
  summary: ParsedEnvSummary;
  /** Ephemeral value map keyed by `row.id`; store only in a ref and clear immediately after use. */
  values: Map<string, string>;
};

export function parseDotEnvContent(fileName: string, content: string): ParsedEnvBundle {
  const cleaned = content.startsWith("\uFEFF") ? content.slice(1) : content;
  const fileByteLength = utf8ByteLength(cleaned);
  if (fileByteLength > MAX_ENV_FILE_BYTES) {
    throw new Error(
      `This file is larger than the ${Math.round(MAX_ENV_FILE_BYTES / 1024)} KB import limit. Split it or select a standard .env file.`,
    );
  }

  const lines = cleaned.split(/\r?\n/);
  const rows: ParsedEnvRow[] = [];
  const values = new Map<string, string>();
  const lastValidRowIndexByName = new Map<string, number>();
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

    const withoutExport = trimmed.startsWith("export ")
      ? trimmed.slice("export ".length).trimStart()
      : trimmed;
    const eqIndex = withoutExport.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }

    if (rows.length >= MAX_ENV_ROWS) {
      values.clear();
      throw new Error(
        `This file has more than ${MAX_ENV_ROWS} KEY=VALUE entries. Split it into smaller .env files before importing so no keys are omitted.`,
      );
    }

    const rawKey = withoutExport.slice(0, eqIndex).trim();
    let rawRight = withoutExport.slice(eqIndex + 1);
    let parsed = parseRawValue(rawRight);

    // Consume multiline quoted values so continuation lines are not misparsed as keys.
    if (parsed.unclosedQuote) {
      const quoteChar = rawRight.trimStart()[0];
      const buffer = [rawRight];
      while (i < lines.length) {
        const nextLine = lines[i];
        i += 1;
        buffer.push(nextLine);
        const joined = buffer.join("\n");
        const attempt = parseRawValue(joined);
        if (!attempt.unclosedQuote) {
          parsed = attempt;
          rawRight = joined;
          break;
        }
        if (nextLine.trimEnd().endsWith(quoteChar)) {
          parsed = { value: joined, unclosedQuote: false };
          break;
        }
      }
      if (parsed.unclosedQuote) {
        parsed = { value: buffer.join("\n"), unclosedQuote: true };
      }
    }

    const id = `env-row-${startLine}-${rows.length}`;
    const valueByteLength = utf8ByteLength(parsed.value);
    const normalizedName = rawKey;
    const validKey = isValidVaultSegment(normalizedName, false);

    // Supersede any earlier valid definition whenever the same valid key is
    // reassigned later — even if the later line is empty or invalid.
    if (validKey) {
      const previousIndex = lastValidRowIndexByName.get(normalizedName);
      if (previousIndex !== undefined) {
        const previous = rows[previousIndex];
        values.delete(previous.id);
        rows[previousIndex] = {
          ...previous,
          status: "duplicate",
          reason: `Superseded by a later definition of ${normalizedName} on line ${startLine}.`,
        };
        lastValidRowIndexByName.delete(normalizedName);
      }
    }

    let row: ParsedEnvRow;
    if (!validKey) {
      row = {
        id,
        line: startLine,
        rawKey,
        normalizedName,
        valueByteLength,
        status: "invalid_key",
        reason:
          'Key name must use letters, numbers, ".", "_", or "-", be 63 bytes or fewer, and cannot be "latest".',
      };
    } else if (parsed.value.length === 0) {
      row = {
        id,
        line: startLine,
        rawKey,
        normalizedName,
        valueByteLength: 0,
        status: "empty",
        reason: "Empty values are skipped.",
      };
    } else if (parsed.unclosedQuote || hasControlChars(parsed.value)) {
      row = {
        id,
        line: startLine,
        rawKey,
        normalizedName,
        valueByteLength,
        status: "control_chars",
        reason:
          "Multiline values and control characters are not supported by the native keychain format. Base64-encode multiline keys before importing.",
      };
    } else if (valueByteLength > MAX_SECRET_VALUE_BYTES) {
      row = {
        id,
        line: startLine,
        rawKey,
        normalizedName,
        valueByteLength,
        status: "oversized",
        reason: `Exceeds the ${Math.round(MAX_SECRET_VALUE_BYTES / 1024)} KB per-secret limit.`,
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
        status: "valid",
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
      truncated,
    },
    values,
  };
}

/** Generates a value-free `.env.guard` reference template safe to commit or inspect. */
export function buildReferenceTemplate(
  scope: string,
  entries: ReadonlyArray<{ name: string; field?: string }>,
): string {
  const header = [
    "# HOL Guard Vault reference map — contains reference names only, never secret values.",
    `# Scope: ${scope}`,
  ];
  const lines = entries.map(
    (entry) =>
      `${entry.name}=${buildNativeReference(scope, entry.name, entry.field ?? "value")}`,
  );
  return [...header, ...lines].join("\n");
}
