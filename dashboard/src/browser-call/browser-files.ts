import type { GuardApprovalRequest, GuardBrowserCardFileV1, GuardBrowserCardV1 } from "../guard-types";
import { CORE_STRING_LIMIT, recordOf, selectToolInput } from "../mcp-call/mcp-input";

/**
 * Argument names a browser driver may read a file path from. The card lists the
 * paths in every one of them, so an extra field cannot stand in for the file the
 * driver really reads.
 */
const FILE_KEYS = ["paths", "filePath", "filePaths", "filename", "files", "path"] as const;
const SHOWN = 5;
/** Longest folder or name shown in full; the rest is cut at the start with an ellipsis. */
const MAX_SHOWN_PART = 240;
/** The field spellings core's Cline adapter accepts for the MCP server and tool. */
const CLINE_SERVER_KEYS = ["server", "serverName", "server_name", "mcpServer"] as const;
const CLINE_TOOL_KEYS = ["tool", "toolName", "tool_name", "resource"] as const;

/** `cut`: the path is as long as core keeps and ends in an ellipsis, so its end may be missing. */
export type BrowserFile = {
  name: string;
  folder: string | null;
  looksSensitive: boolean;
  cut: boolean;
  /** Bytes, when Core read the file. */
  size?: number | null;
  /** Core found the file outside the workspace the agent works in. */
  outside?: boolean;
};
/** `moreSensitive` and `moreCut` count the files past the shown ones that look like keys or may be cut. */
export type BrowserFiles = {
  direction: "sends" | "saves";
  files: BrowserFile[];
  more: number;
  moreSensitive: number;
  moreCut: number;
  /** Core listed the files: `moreSensitive` then also counts files outside the workspace. */
  core?: boolean;
};

/**
 * Names and folders that usually hold keys or sign-in data. The card only words
 * this as a hint: an upload always asks, so this changes no decision.
 */
const SENSITIVE_FOLDER =
  /(^|[\\/])(\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|\.config[\\/]gcloud|\.password-store|Keychains)([\\/]|$)/i;
// Browser profiles keep sign-ins in `Cookies` and saved passwords in `Login Data` or `Login Data For Account`; shell history often holds pasted secrets.
const SENSITIVE_NAME =
  /^(id_(rsa|dsa|ecdsa|ed25519)(_sk)?|\.env(\.(?!example$|sample$|template$)[\w.-]+)?|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.vault-token|\.git-credentials|credentials(\.json)?|kubeconfig|Cookies|Login Data( For Account)?|cookies\.sqlite|logins\.json|key[34]\.db|wallet\.dat|\.(bash|zsh)_history|.*\.(pem|key|p12|pfx|jks|keystore|kdbx|keychain(-db)?|ovpn))$/i;

function tail(text: string): string {
  return text.length > MAX_SHOWN_PART ? `…${text.slice(text.length - MAX_SHOWN_PART + 1)}` : text;
}

/**
 * Core cuts a long string to its limit and ends it with an ellipsis. A path that
 * long ending in one may have been cut, or may really end that way, so the card
 * keeps the recorded name and says the end may be missing.
 */
function mayBeCut(path: string): boolean {
  return path.endsWith("…") && Array.from(path).length >= CORE_STRING_LIMIT;
}

function split(path: string): BrowserFile {
  const trimmed = path.replace(/[\\/]+$/, "");
  const cut = Math.max(trimmed.lastIndexOf("/"), trimmed.lastIndexOf("\\"));
  const name = cut >= 0 ? trimmed.slice(cut + 1) : trimmed;
  const folder = cut > 0 ? trimmed.slice(0, cut) : cut === 0 ? trimmed.slice(0, 1) : null;
  // Checks read the whole path; only the shown text is shortened, so a long path is never left out.
  return {
    name: tail(name || trimmed),
    folder: folder === null ? null : tail(folder),
    looksSensitive: SENSITIVE_NAME.test(name) || SENSITIVE_FOLDER.test(trimmed),
    cut: mayBeCut(path),
  };
}

function pathsOf(value: unknown): string[] {
  const list = Array.isArray(value) ? value : [value];
  return list.filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0);
}

/**
 * A Cline MCP call (any server and tool field spelling core reads) wraps the browser tool's own arguments in `arguments`, as core reads it.
 * Core unwraps only when the request came from Cline, so another app's top-level arguments are never replaced by look-alike fields.
 * `mcpServer` is the server Core named for the call, which it may take from the tool name alone.
 */
export function driverArguments(
  input: Record<string, unknown> | null,
  harness: string | null | undefined,
  mcpServer: string | null | undefined = null,
): Record<string, unknown> | null {
  if (harness?.trim().toLowerCase() !== "cline") return input;
  const inner = recordOf(input?.arguments);
  const named = (keys: readonly string[]) => keys.some((key) => typeof input?.[key] === "string" && input[key] !== "");
  const identified = (mcpServer ?? "").trim() !== "" || (named(CLINE_SERVER_KEYS) && named(CLINE_TOOL_KEYS));
  return inner !== null && identified ? inner : input;
}

const STRICT_MARKS = new Set(["secret_shaped", "outside_workspace"]);

function countOrUndefined(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

/** The upload file list a Core card carries (BPN-T064); anything malformed is dropped. */
export function parseCardFiles(detail: Record<string, unknown>): Pick<GuardBrowserCardV1["detail"], "files" | "more_files" | "more_strict_files"> {
  if (!Array.isArray(detail.files)) return {};
  const files: GuardBrowserCardFileV1[] = [];
  for (const entry of detail.files) {
    const file = recordOf(entry);
    if (file === null || typeof file.name !== "string" || file.name === "") continue;
    const size = countOrUndefined(file.size);
    const strict = typeof file.strict === "string" && STRICT_MARKS.has(file.strict)
      ? (file.strict as GuardBrowserCardFileV1["strict"])
      : undefined;
    files.push({ name: file.name, ...(size === undefined ? {} : { size }), ...(strict === undefined ? {} : { strict }) });
  }
  return {
    files,
    more_files: countOrUndefined(detail.more_files) ?? 0,
    more_strict_files: countOrUndefined(detail.more_strict_files) ?? 0,
  };
}

/** The files Core listed for an upload, which it read from disk and marked strict. */
function coreFiles(card: GuardBrowserCardV1): BrowserFiles | null {
  const files = card.detail.files ?? [];
  if (files.length === 0) return null;
  return {
    direction: "sends",
    files: files.map((file) => ({
      ...split(file.name),
      // Core read the file and its marking is the answer; a name that only looks like a key
      // file in the workspace is not flagged.
      looksSensitive: file.strict === "secret_shaped",
      outside: file.strict === "outside_workspace",
      size: file.size ?? null,
    })),
    more: card.detail.more_files ?? 0,
    moreSensitive: card.detail.more_strict_files ?? 0,
    moreCut: 0,
    core: true,
  };
}

/**
 * The files an upload sends or a download saves, read from the live request the
 * way the card reads code it runs. Masked input stays hidden.
 */
export function browserFiles(item: GuardApprovalRequest, card: GuardBrowserCardV1): BrowserFiles | null {
  if ((card.verb !== "upload" && card.verb !== "download") || card.detail.input_masked) return null;
  const listed = card.verb === "upload" ? coreFiles(card) : null;
  if (listed !== null) return listed;
  const input = driverArguments(
    selectToolInput(recordOf(item.action_envelope_json?.raw_payload_redacted)).record,
    item.harness,
    item.action_envelope_json?.mcp_server,
  );
  if (input === null) return null;
  // No dedupe: redaction can give two different files the same text, and each still moves.
  const paths = FILE_KEYS.flatMap((key) => pathsOf(input[key]));
  if (paths.length === 0) return null;
  // Every path is checked, so a key file past the shown ones still counts.
  const all = paths.map(split);
  return {
    direction: card.verb === "upload" ? "sends" : "saves",
    files: all.slice(0, SHOWN),
    more: Math.max(0, all.length - SHOWN),
    moreSensitive: all.slice(SHOWN).filter((file) => file.looksSensitive).length,
    moreCut: all.slice(SHOWN).filter((file) => file.cut).length,
  };
}
