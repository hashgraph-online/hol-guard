import type { GuardApprovalRequest, GuardBrowserCardV1 } from "../guard-types";
import { CORE_STRING_LIMIT, recordOf, selectToolInput } from "../mcp-call/mcp-input";

/** Argument names the shipped browser driver profiles read a file path from. */
const FILE_KEYS = ["paths", "filePath", "filename", "files", "path"] as const;
const SHOWN = 5;
/** Longest folder or name shown in full; the rest is cut at the start with an ellipsis. */
const MAX_SHOWN_PART = 240;
/** The field spellings core's Cline adapter accepts for the MCP server and tool. */
const CLINE_SERVER_KEYS = ["server", "serverName", "server_name", "mcpServer"] as const;
const CLINE_TOOL_KEYS = ["tool", "toolName", "tool_name", "resource"] as const;

/** `cut`: core kept only the start of this path, so its real name is unknown. */
export type BrowserFile = { name: string; folder: string | null; looksSensitive: boolean; cut: boolean };
/** `moreSensitive`: files past the shown ones that look like keys or were cut. */
export type BrowserFiles = { direction: "sends" | "saves"; files: BrowserFile[]; more: number; moreSensitive: number };

/**
 * Names and folders that usually hold keys or sign-in data. The card only words
 * this as a hint: an upload always asks, so this changes no decision.
 */
const SENSITIVE_FOLDER = /(^|[\\/])(\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|\.config[\\/]gcloud)([\\/]|$)/i;
const SENSITIVE_NAME =
  /^(id_(rsa|dsa|ecdsa|ed25519)(_sk)?|\.env(\.(?!example$|sample$|template$)[\w.-]+)?|\.netrc|\.npmrc|\.pypirc|\.git-credentials|credentials(\.json)?|.*\.(pem|key|p12|pfx|kdbx|keychain(-db)?|ovpn))$/i;

function tail(text: string): string {
  return text.length > MAX_SHOWN_PART ? `…${text.slice(text.length - MAX_SHOWN_PART + 1)}` : text;
}

/** Core marks a string it cut at its limit with a final ellipsis. */
function wasCut(path: string): boolean {
  return path.endsWith("…") && Array.from(path).length >= CORE_STRING_LIMIT;
}

function split(path: string): BrowserFile {
  if (wasCut(path)) {
    // The end of the path, and so the file name, is gone. Show the start and treat it as worth a look.
    return { name: "Name cut off", folder: tail(path), looksSensitive: true, cut: true };
  }
  const trimmed = path.replace(/[\\/]+$/, "");
  const cut = Math.max(trimmed.lastIndexOf("/"), trimmed.lastIndexOf("\\"));
  const name = cut >= 0 ? trimmed.slice(cut + 1) : trimmed;
  const folder = cut > 0 ? trimmed.slice(0, cut) : cut === 0 ? trimmed.slice(0, 1) : null;
  // Checks read the whole path; only the shown text is shortened, so a long path is never left out.
  return {
    name: tail(name || trimmed),
    folder: folder === null ? null : tail(folder),
    looksSensitive: SENSITIVE_NAME.test(name) || SENSITIVE_FOLDER.test(trimmed),
    cut: false,
  };
}

function pathsOf(value: unknown): string[] {
  const list = Array.isArray(value) ? value : [value];
  return list.filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0);
}

/** A Cline MCP call (any server and tool field spelling core reads) wraps the browser tool's own arguments in `arguments`, as core reads it. */
function driverArguments(input: Record<string, unknown> | null): Record<string, unknown> | null {
  const inner = recordOf(input?.arguments);
  const named = (keys: readonly string[]) => keys.some((key) => typeof input?.[key] === "string" && input[key] !== "");
  return inner !== null && named(CLINE_SERVER_KEYS) && named(CLINE_TOOL_KEYS) ? inner : input;
}

/**
 * The files an upload sends or a download saves, read from the live request the
 * way the card reads code it runs. Masked input stays hidden.
 */
export function browserFiles(item: GuardApprovalRequest, card: GuardBrowserCardV1): BrowserFiles | null {
  if ((card.verb !== "upload" && card.verb !== "download") || card.detail.input_masked) return null;
  const input = driverArguments(selectToolInput(recordOf(item.action_envelope_json?.raw_payload_redacted)).record);
  if (input === null) return null;
  const key = FILE_KEYS.find((candidate) => pathsOf(input[candidate]).length > 0);
  if (key === undefined) return null;
  // No dedupe: redaction can give two different files the same text, and each still moves.
  const paths = pathsOf(input[key]);
  // Every path is checked, so a key file past the shown ones still counts.
  const all = paths.map(split);
  return {
    direction: card.verb === "upload" ? "sends" : "saves",
    files: all.slice(0, SHOWN),
    more: Math.max(0, all.length - SHOWN),
    moreSensitive: all.slice(SHOWN).filter((file) => file.looksSensitive).length,
  };
}
