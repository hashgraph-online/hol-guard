import { fetchBrowserProtectionApi } from "../guard-api";

/**
 * The connect page's address: `/extensions/browser/connect/<driver>/<harness>`,
 * with a third `/<version>` segment when the link pins a version other than
 * the one Guard ships.
 */
export const BROWSER_CONNECT_PREFIX = "/extensions/browser/connect/";

export const CONNECT_HARNESSES: readonly { id: string; label: string }[] = [
  { id: "claude-code", label: "Claude Code" },
  { id: "codex", label: "Codex" },
  { id: "cursor", label: "Cursor" },
];

export type BrowserConnectTarget = { driver: string; harness: string; version?: string };

const SEGMENT = /^[a-z0-9][a-z0-9._-]{0,63}$/;
/** An exact stable version, the only kind Guard pins. */
const VERSION = /^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$/;

/** The driver and AI tool a connect page address names, `null` for any other address. */
export function parseBrowserConnectPath(pathname: string): BrowserConnectTarget | null {
  if (!pathname.startsWith(BROWSER_CONNECT_PREFIX)) return null;
  const parts = pathname.slice(BROWSER_CONNECT_PREFIX.length).split("/");
  if (parts.length < 2 || parts.length > 3 || !SEGMENT.test(parts[0]) || !SEGMENT.test(parts[1])) return null;
  if (parts.length === 3 && !VERSION.test(parts[2])) return null;
  return parts.length === 3 ? { driver: parts[0], harness: parts[1], version: parts[2] } : { driver: parts[0], harness: parts[1] };
}

export function browserConnectPath(target: BrowserConnectTarget): string {
  const version = target.version ? `/${target.version}` : "";
  return `${BROWSER_CONNECT_PREFIX}${target.driver}/${target.harness}${version}`;
}

/** Mirrors `ServerPlan.action` in `cloud_actions_host_config_server.rs`. */
export type BrowserConnectAction = "create_file" | "add" | "repin" | "already_connected" | "conflict" | "unreadable";

/** The version the entry starts, and what Guard knows about who published it. */
export type BrowserDriverPin = {
  version: string;
  shipped: boolean;
  publishedAt: string | null;
  /** `null` when Guard cannot say who published the version it ships. */
  samePublisher: boolean | null;
  warnings: string[];
};

/** `entrySha256` is a digest of the whole entry, so a change to any other part of it shows. */
export type BrowserPinnedEntry = { name: string; from: string; to: string; entrySha256: string };
/**
 * `from` is the package word the entry starts now, such as `example-driver@latest`.
 * `launchSha256` is a digest of its start command, and `null` when another
 * floating entry starts the same command.
 */
export type BrowserPinOffer = {
  entry: string;
  from: string;
  version: string;
  entrySha256: string;
  launchSha256: string | null;
};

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
  /** The person's own entry this change pins, and the package words before and after. */
  pinnedEntry: BrowserPinnedEntry | null;
  /** The floating entry Guard can pin after one confirmation, and the version it would start. */
  pinOffer: BrowserPinOffer | null;
  /** A version an entry starts that Guard never recorded, and how to record it. */
  unrecordedVersion: string | null;
  unrecordedNote: string | null;
  /** The entry already starts the pinned version; confirming only records it. */
  recordsOnly: boolean;
  pin: BrowserDriverPin | null;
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

const ACTIONS: readonly BrowserConnectAction[] = ["create_file", "add", "repin", "already_connected", "conflict", "unreadable"];

function texts(value: unknown): string[] {
  return Array.isArray(value) ? value.flatMap((item) => (text(item) === null ? [] : [item as string])) : [];
}

function normalizePin(value: unknown): BrowserDriverPin | null {
  if (!isRecord(value)) return null;
  const version = text(value.version);
  if (version === null) return null;
  return {
    version,
    shipped: value.shipped === true,
    publishedAt: text(value.published_at),
    samePublisher: typeof value.same_publisher === "boolean" ? value.same_publisher : null,
    warnings: texts(value.warnings),
  };
}

function normalizePinnedEntry(value: unknown): BrowserPinnedEntry | null {
  if (!isRecord(value)) return null;
  const name = text(value.name);
  const from = text(value.from);
  const to = text(value.to);
  const entrySha256 = text(value.entry_sha256);
  if (name === null || from === null || to === null || entrySha256 === null) return null;
  return { name, from, to, entrySha256 };
}

function normalizePinOffer(value: unknown): BrowserPinOffer | null {
  if (!isRecord(value)) return null;
  const entry = text(value.entry);
  const from = text(value.from);
  const version = text(value.version);
  const entrySha256 = text(value.entry_sha256);
  if (entry === null || from === null || version === null || entrySha256 === null) return null;
  return { entry, from, version, entrySha256, launchSha256: text(value.launch_sha256) };
}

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
    connectedAs: texts(payload.connected_as),
    problem: text(payload.problem),
    isolatedProfile: payload.isolated_profile === true,
    beforeSha256: text(payload.before_sha256),
    restartNote: text(payload.restart_note) ?? "Restart the AI tool to load the browser tools.",
    floatingEntries: texts(payload.floating_entries),
    pinNote: text(payload.pin_note),
    pinnedEntry: normalizePinnedEntry(payload.pinned_entry),
    pinOffer: normalizePinOffer(payload.pin_offer),
    unrecordedVersion: text(payload.unrecorded_version),
    unrecordedNote: text(payload.unrecorded_note),
    recordsOnly: payload.records_only === true,
    pin: normalizePin(payload.pin),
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
  const { driver, harness, version } = target;
  return normalizePreview(await post("/v1/browser/drivers/connect/preview", version ? { driver, harness, version } : { driver, harness }));
}

/**
 * Writes the previewed entry and answers whether Guard recorded the driver
 * version. A file changed since the preview answers `settings_changed` (409);
 * a confirmation that only records answers `driver_not_recorded` (503) when
 * the store cannot be written. `version` is the one the link named, sent
 * even when it is the shipped version: naming it is what moves an entry Guard
 * pinned at another version back.
 */
export async function confirmBrowserConnect(preview: BrowserConnectPreview, version?: string): Promise<{ driverRecorded: boolean; wrote: string[] }> {
  if (preview.challenge === null) throw new BrowserConnectError("browser_nothing_to_change", 400);
  const answer = await post("/v1/browser/drivers/connect", {
    driver: preview.driverId,
    harness: preview.harness,
    before_sha256: preview.beforeSha256,
    proof: preview.challenge,
    ...(version ? { version } : {}),
  });
  const wrote = isRecord(answer.wrote) ? texts(answer.wrote.lines) : [];
  return { driverRecorded: answer.driver_recorded === true, wrote };
}

/** Where a connected driver stands against newer published versions. */
export type BrowserDriverUpdate = {
  driver: string;
  label: string;
  pinnedVersion: string | null;
  /** AI tools that start this version from the entry Guard wrote, which one click re-pins. */
  harnesses: string[];
  /** AI tools that start it from an entry of the person's own, changed only by hand. */
  manualHarnesses: string[];
  /** `waiting` is younger than the cool-down and is not offered yet. */
  state: "current" | "waiting" | "available" | "publisher_changed" | "publisher_unknown" | "unknown";
  version: string | null;
  offeredAfter: string | null;
};

const UPDATE_STATES: readonly BrowserDriverUpdate["state"][] = ["current", "waiting", "available", "publisher_changed", "publisher_unknown", "unknown"];

export function normalizeUpdates(payload: unknown): BrowserDriverUpdate[] {
  if (!isRecord(payload) || !Array.isArray(payload.updates)) return [];
  return payload.updates.flatMap((row) => {
    if (!isRecord(row)) return [];
    const driver = text(row.driver);
    const update = isRecord(row.update) ? row.update : {};
    const state = UPDATE_STATES.find((candidate) => candidate === update.state) ?? "unknown";
    if (driver === null) return [];
    return [{
      driver,
      label: text(row.label) ?? driver,
      pinnedVersion: text(row.pinned_version),
      harnesses: texts(row.harnesses),
      manualHarnesses: texts(row.manual_harnesses),
      state,
      version: text(update.version),
      offeredAfter: text(update.offered_after),
    }];
  });
}

/** Asks the registry for newer versions of each connected driver. Never moves a pin. */
export async function fetchBrowserDriverUpdates(): Promise<BrowserDriverUpdate[]> {
  const response = await fetchBrowserProtectionApi("/v1/browser/drivers/updates");
  if (!response.ok) return [];
  return normalizeUpdates(await response.json().catch(() => null));
}

/** An AI tool that still runs the browser server it had before connect. */
export type BrowserDriverRestart = {
  driver: string;
  harness: string;
  harnessLabel: string;
  /** "Restart <tool> to finish connecting." */
  message: string;
  detail: string;
};

export function normalizeRestarts(payload: unknown): BrowserDriverRestart[] {
  if (!isRecord(payload) || !Array.isArray(payload.connections)) return [];
  return payload.connections.flatMap((row) => {
    if (!isRecord(row) || !isRecord(row.restart) || row.restart.restart_required !== true) return [];
    const driver = text(row.driver);
    const harness = text(row.harness);
    const message = text(row.restart.message);
    if (driver === null || harness === null || message === null) return [];
    return [{
      driver,
      harness,
      harnessLabel: text(row.harness_label) ?? harness,
      message,
      detail: text(row.restart.detail) ?? message,
    }];
  });
}

/**
 * Reads which AI tools still run a browser server from before connect. Rejects when the answer
 * cannot be read, so a notice on screen stays until Guard says the restart is done.
 */
export async function fetchBrowserDriverRestarts(): Promise<BrowserDriverRestart[]> {
  const response = await fetchBrowserProtectionApi("/v1/browser/drivers/connections");
  if (!response.ok) throw new Error("Guard could not read the browser connections");
  const payload: unknown = await response.json();
  if (!isRecord(payload) || !Array.isArray(payload.connections)) {
    throw new Error("Guard returned an unexpected list of browser connections");
  }
  return normalizeRestarts(payload);
}

/** An entry that starts whatever driver version is newest, which Guard can pin. */
export type BrowserDriverFloat = {
  driver: string;
  driverLabel: string;
  harness: string;
  harnessLabel: string;
} & BrowserPinOffer;

export function normalizeFloats(payload: unknown): BrowserDriverFloat[] {
  if (!isRecord(payload) || !Array.isArray(payload.connections)) return [];
  return payload.connections.flatMap((row) => {
    if (!isRecord(row)) return [];
    const driver = text(row.driver);
    const harness = text(row.harness);
    const offer = normalizePinOffer(row.pin_offer);
    if (driver === null || harness === null || offer === null) return [];
    return [{
      driver,
      driverLabel: text(row.driver_label) ?? driver,
      harness,
      harnessLabel: text(row.harness_label) ?? harness,
      ...offer,
    }];
  });
}

export async function fetchBrowserDriverFloats(): Promise<BrowserDriverFloat[]> {
  const response = await fetchBrowserProtectionApi("/v1/browser/drivers/connections");
  if (!response.ok) return [];
  return normalizeFloats(await response.json().catch(() => null));
}
