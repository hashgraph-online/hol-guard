import { fetchBrowserProtectionApi } from "../guard-api";

/** The connect page's address: `/extensions/browser/connect/<driver>/<harness>`. */
export const BROWSER_CONNECT_PREFIX = "/extensions/browser/connect/";

export const CONNECT_HARNESSES: readonly { id: string; label: string }[] = [
  { id: "claude-code", label: "Claude Code" },
  { id: "codex", label: "Codex" },
  { id: "cursor", label: "Cursor" },
];

export type BrowserConnectTarget = { driver: string; harness: string };

/** The driver and AI tool a connect page address names, `null` for any other address. */
export function parseBrowserConnectPath(pathname: string): BrowserConnectTarget | null {
  if (!pathname.startsWith(BROWSER_CONNECT_PREFIX)) return null;
  const parts = pathname.slice(BROWSER_CONNECT_PREFIX.length).split("/");
  if (parts.length !== 2 || parts.some((part) => !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(part))) return null;
  return { driver: parts[0], harness: parts[1] };
}

export function browserConnectPath(target: BrowserConnectTarget): string {
  return `${BROWSER_CONNECT_PREFIX}${target.driver}/${target.harness}`;
}

/** Mirrors `ServerPlan.action` in `cloud_actions_host_config_server.rs`. */
export type BrowserConnectAction = "create_file" | "add" | "already_connected" | "conflict" | "unreadable";

export type BrowserConnectPreview = {
  driverId: string;
  driverLabel: string;
  harness: string;
  harnessLabel: string;
  settingsPath: string;
  serverName: string;
  entry: unknown;
  action: BrowserConnectAction;
  connectedAs: string[];
  problem: string | null;
  isolatedProfile: boolean;
  beforeSha256: string | null;
  restartNote: string;
  /** Entries that start the driver without its exact version, by server name. */
  floatingEntries: string[];
  /** What to change so those entries start the connected version. */
  pinNote: string | null;
  /** The entry already starts the pinned version; confirming only records it. */
  recordsOnly: boolean;
  challenge: string | null;
};

export class BrowserConnectError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, status: number, message?: string) {
    super(message ?? code);
    this.name = "BrowserConnectError";
    this.code = code;
    this.status = status;
  }
}

type Json = Record<string, unknown>;

function isRecord(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

const ACTIONS: readonly BrowserConnectAction[] = ["create_file", "add", "already_connected", "conflict", "unreadable"];

export function normalizePreview(payload: unknown): BrowserConnectPreview {
  if (!isRecord(payload)) throw new BrowserConnectError("browser_answer_invalid", 200);
  const driver = isRecord(payload.driver) ? payload.driver : {};
  const harness = isRecord(payload.harness) ? payload.harness : {};
  const action = ACTIONS.find((candidate) => candidate === payload.action);
  const driverId = text(driver.id);
  const harnessId = text(harness.id);
  const settingsPath = text(payload.settings_path);
  if (!action || driverId === null || harnessId === null || settingsPath === null) {
    throw new BrowserConnectError("browser_answer_invalid", 200);
  }
  return {
    driverId,
    driverLabel: text(driver.label) ?? driverId,
    harness: harnessId,
    harnessLabel: text(harness.label) ?? harnessId,
    settingsPath,
    serverName: text(payload.server_name) ?? "",
    entry: payload.entry ?? null,
    action,
    connectedAs: Array.isArray(payload.connected_as) ? payload.connected_as.flatMap((name) => (text(name) === null ? [] : [name as string])) : [],
    problem: text(payload.problem),
    isolatedProfile: payload.isolated_profile === true,
    beforeSha256: text(payload.before_sha256),
    restartNote: text(payload.restart_note) ?? "Restart the AI tool to load the browser tools.",
    floatingEntries: Array.isArray(payload.floating_entries)
      ? payload.floating_entries.flatMap((name) => (text(name) === null ? [] : [name as string]))
      : [],
    pinNote: text(payload.pin_note),
    recordsOnly: payload.records_only === true,
    challenge: text(payload.challenge),
  };
}

async function post(path: string, body: Json): Promise<Json> {
  const response = await fetchBrowserProtectionApi(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok || !isRecord(payload)) {
    const code = isRecord(payload) && typeof payload.error === "string" ? payload.error : "browser_request_failed";
    const message = isRecord(payload) ? text(payload.message) ?? undefined : undefined;
    throw new BrowserConnectError(code, response.status, message);
  }
  return payload;
}

/** Reads the AI tool's settings and shows the exact entry; writes nothing. */
export async function previewBrowserConnect(target: BrowserConnectTarget): Promise<BrowserConnectPreview> {
  return normalizePreview(await post("/v1/browser/drivers/connect/preview", { ...target }));
}

/**
 * Writes the previewed entry and answers whether Guard recorded the driver
 * version. A file changed since the preview answers `settings_changed` (409);
 * a confirmation that only records answers `driver_not_recorded` (503) when
 * the store cannot be written.
 */
export async function confirmBrowserConnect(preview: BrowserConnectPreview): Promise<{ driverRecorded: boolean }> {
  if (preview.challenge === null) throw new BrowserConnectError("browser_nothing_to_change", 400);
  const answer = await post("/v1/browser/drivers/connect", {
    driver: preview.driverId,
    harness: preview.harness,
    before_sha256: preview.beforeSha256,
    proof: preview.challenge,
  });
  return { driverRecorded: answer.driver_recorded === true };
}
