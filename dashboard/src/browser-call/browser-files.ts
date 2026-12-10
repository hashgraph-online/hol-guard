import type { GuardApprovalRequest, GuardBrowserCardV1 } from "../guard-types";
import { recordOf, selectToolInput } from "../mcp-call/mcp-input";

/** Argument names the shipped browser driver profiles read a file path from. */
const FILE_KEYS = ["paths", "filePath", "filename", "files", "path"] as const;
const SHOWN = 5;
const MAX_PATH = 1024;

export type BrowserFile = { name: string; folder: string | null; looksSensitive: boolean };
export type BrowserFiles = { direction: "sends" | "saves"; files: BrowserFile[]; more: number };

/**
 * Names and folders that usually hold keys or sign-in data. The card only words
 * this as a hint: an upload always asks, so this changes no decision.
 */
const SENSITIVE_FOLDER = /(^|[\\/])(\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|\.config[\\/]gcloud)([\\/]|$)/i;
const SENSITIVE_NAME =
  /^(id_(rsa|dsa|ecdsa|ed25519)(_sk)?|\.env(\.(?!example$|sample$|template$)[\w.-]+)?|\.netrc|\.npmrc|\.pypirc|\.git-credentials|credentials(\.json)?|.*\.(pem|key|p12|pfx|kdbx|keychain(-db)?|ovpn))$/i;

function split(path: string): BrowserFile {
  const trimmed = path.replace(/[\\/]+$/, "");
  const cut = Math.max(trimmed.lastIndexOf("/"), trimmed.lastIndexOf("\\"));
  const name = cut >= 0 ? trimmed.slice(cut + 1) : trimmed;
  const folder = cut > 0 ? trimmed.slice(0, cut) : cut === 0 ? trimmed.slice(0, 1) : null;
  return { name: name || trimmed, folder, looksSensitive: SENSITIVE_NAME.test(name) || SENSITIVE_FOLDER.test(trimmed) };
}

function pathsOf(value: unknown): string[] {
  const list = Array.isArray(value) ? value : [value];
  return list.filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0 && entry.length <= MAX_PATH);
}

/** A Cline MCP call (`server_name`/`tool_name` or `server`/`tool`) wraps the browser tool's own arguments in `arguments`, as core reads it. */
function driverArguments(input: Record<string, unknown> | null): Record<string, unknown> | null {
  const inner = recordOf(input?.arguments);
  const server = input?.server_name ?? input?.server;
  const tool = input?.tool_name ?? input?.tool;
  return inner !== null && typeof server === "string" && typeof tool === "string" ? inner : input;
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
  return {
    direction: card.verb === "upload" ? "sends" : "saves",
    files: paths.slice(0, SHOWN).map(split),
    more: Math.max(0, paths.length - SHOWN),
  };
}
