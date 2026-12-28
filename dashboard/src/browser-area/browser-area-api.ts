import { normalizeHolds, type BrowserHold } from "./browser-area-holds";
import { normalizeHistory, type BrowserHistory } from "./browser-area-history";
import { fetchBrowserProtectionApi } from "../guard-api";
import { normalizeBrowserRoutes, type BrowserRoutesRead } from "./browser-area-routes";
import { normalizeConnections, type BrowserConnectionRow } from "./browser-area-connections";
import { normalizeUnlistedSample, type UnlistedToolRow } from "./browser-area-unlisted";
import { normalizePasswords, type NewPassword, type SavedPassword } from "./browser-area-passwords";
import { isRecord, text, whole, type Json } from "./browser-area-fields";

/** Mirrors the `profile_mode` text of `/v1/browser/sessions`. */
export type BrowserProfileMode = "isolated" | "dedicated" | "remote-debugging" | "shared" | "unknown";

export type BrowserSessionRow = {
  sessionDigest: string;
  harness: string;
  driverIdentityHash: string;
  profileMode: BrowserProfileMode;
  sharedProfile: boolean;
  currentOrigin: string | null;
  debuggingPorts: number[];
  firstSeenUnix: number;
  lastSeenUnix: number;
};

export type BrowserGrantRow = {
  decisionId: number;
  harness: string;
  target: string;
  site: string | null;
  category: string | null;
  driverIdentityHash: string | null;
  serverIdentityHash: string | null;
  expiresAt: string | null;
  remainingSeconds: number | null;
  /** When it last answered a call, or null when it never did or Guard was not counting yet. */
  lastUsedUnix: number | null;
  /** Whole days without a use, once Guard suggests removing the grant. Null before that. */
  staleDays: number | null;
};

export type BrowserSiteRow = {
  decisionId: number;
  harness: string;
  target: string;
  decision: "allow" | "block";
  site: string | null;
  siteGroup: string | null;
  category: string | null;
  verb: string | null;
  profileMode: string | null;
  driverIdentityHash: string | null;
  expiresAt: string | null;
};

export type BrowserDriverRow = {
  id: string;
  name: string;
  publisherName: string;
  publisherVerified: boolean;
  trustClass: string;
  profileModeDefault: string;
  toolCount: number;
  profileDigest: string | null;
};

/** BP-T171: how often Guard asked on a site a live session names, and how the user answered. */
export type BrowserPromptCountRow = {
  site: string;
  raised: number;
  allowed: number;
  denied: number;
  expired: number;
  suggestSiteGrant: boolean;
};

/** BPN-T031: a browser card nobody answered before Guard retired it. */
export type BrowserExpiredAsk = {
  requestId: string;
  harness: string;
  intent: string;
  site: string | null;
  expiredAt: string | null;
  canAskAgain: boolean;
};

export class BrowserProtectionApiError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, status: number) {
    super(code);
    this.name = "BrowserProtectionApiError";
    this.code = code;
    this.status = status;
  }
}

const PROFILE_MODES: readonly BrowserProfileMode[] = ["isolated", "dedicated", "remote-debugging", "shared", "unknown"];

/** Rows with a missing required field are dropped, so one bad row never hides the rest. */
function rows<T>(payload: unknown, key: string, read: (row: Json) => T | null): T[] {
  if (!isRecord(payload) || !Array.isArray(payload[key])) {
    throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  }
  return payload[key].flatMap((row) => {
    const parsed = isRecord(row) ? read(row) : null;
    return parsed === null ? [] : [parsed];
  });
}

export function normalizeSessions(payload: unknown): BrowserSessionRow[] {
  return rows(payload, "sessions", (row) => {
    const sessionDigest = text(row.session_digest);
    const harness = text(row.harness);
    const firstSeenUnix = whole(row.first_seen_unix);
    const lastSeenUnix = whole(row.last_seen_unix);
    if (sessionDigest === null || harness === null || firstSeenUnix === null || lastSeenUnix === null) return null;
    const mode = PROFILE_MODES.find((candidate) => candidate === row.profile_mode) ?? "unknown";
    const ports = Array.isArray(row.debugging_ports) ? row.debugging_ports.flatMap((port) => (whole(port) === null ? [] : [port as number])) : [];
    return {
      sessionDigest,
      harness,
      driverIdentityHash: text(row.driver_identity_hash) ?? "",
      profileMode: mode,
      sharedProfile: row.shared_profile === true || mode === "shared" || mode === "remote-debugging",
      currentOrigin: text(row.current_origin),
      debuggingPorts: ports,
      firstSeenUnix,
      lastSeenUnix,
    };
  });
}

export function normalizeGrants(payload: unknown): BrowserGrantRow[] {
  return rows(payload, "grants", (row) => {
    const decisionId = whole(row.decision_id);
    const harness = text(row.harness);
    const target = text(row.target);
    if (decisionId === null || harness === null || target === null) return null;
    const remaining = whole(row.remaining_seconds);
    return {
      decisionId,
      harness,
      target,
      site: text(row.site),
      category: text(row.category),
      driverIdentityHash: text(row.driver_identity_hash),
      serverIdentityHash: text(row.server_identity_hash),
      expiresAt: text(row.expires_at),
      remainingSeconds: remaining === null ? null : Math.max(0, remaining),
      lastUsedUnix: whole(row.last_used_unix),
      staleDays: row.unused === true ? whole(row.unused_days) : null,
    };
  });
}

export function normalizeSites(payload: unknown): BrowserSiteRow[] {
  return rows(payload, "sites", (row) => {
    const decisionId = whole(row.decision_id);
    const harness = text(row.harness);
    const target = text(row.target);
    const decision = row.decision === "allow" || row.decision === "block" ? row.decision : null;
    if (decisionId === null || harness === null || target === null || decision === null) return null;
    return {
      decisionId,
      harness,
      target,
      decision,
      site: text(row.site),
      siteGroup: text(row.site_group),
      category: text(row.category),
      verb: text(row.verb),
      profileMode: text(row.profile_mode),
      driverIdentityHash: text(row.driver_identity_hash),
      expiresAt: text(row.expires_at),
    };
  });
}

export function normalizeDrivers(payload: unknown): BrowserDriverRow[] {
  return rows(payload, "drivers", (row) => {
    const id = text(row.id);
    const name = text(row.name);
    if (id === null || name === null) return null;
    return {
      id,
      name,
      publisherName: text(row.publisher_name) ?? "",
      publisherVerified: row.publisher_verified === true,
      trustClass: text(row.trust_class) ?? "unprofiled",
      profileModeDefault: text(row.profile_mode_default) ?? "unknown",
      toolCount: Math.max(0, whole(row.tool_count) ?? 0),
      profileDigest: text(row.profile_digest),
    };
  });
}

/** Counts ride on the site list. A Core without them sends none, which is not an error. */
export function normalizePromptCounts(payload: unknown): BrowserPromptCountRow[] {
  if (!isRecord(payload) || !Array.isArray(payload.prompt_counts)) return [];
  return rows(payload, "prompt_counts", (row) => {
    const site = text(row.site);
    const raised = whole(row.raised);
    if (site === null || raised === null || raised < 1) return null;
    return {
      site,
      raised,
      allowed: Math.max(0, whole(row.allowed) ?? 0),
      denied: Math.max(0, whole(row.denied) ?? 0),
      expired: Math.max(0, whole(row.expired) ?? 0),
      suggestSiteGrant: row.suggest_site_grant === true,
    };
  });
}

/** A Core without the expired-ask route answers nothing, which is not an error. */
export function normalizeExpiredAsks(payload: unknown): BrowserExpiredAsk[] {
  if (!isRecord(payload) || !Array.isArray(payload.asks)) return [];
  return rows(payload, "asks", (row) => {
    const requestId = text(row.request_id);
    const intent = text(row.intent);
    if (requestId === null || intent === null) return null;
    return {
      requestId,
      harness: text(row.harness) ?? "an agent",
      intent,
      site: text(row.site),
      expiredAt: text(row.expired_at),
      canAskAgain: row.can_ask_again === true,
    };
  });
}

/** The code a failed request is named by. */
export function codeOf(error: unknown): string {
  return error instanceof BrowserProtectionApiError ? error.code : "browser_request_failed";
}

export async function readJson(response: Response): Promise<unknown> {
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const code = isRecord(payload) && typeof payload.error === "string" ? payload.error : "browser_request_failed";
    throw new BrowserProtectionApiError(code, response.status);
  }
  return payload;
}

async function get(path: string, signal?: AbortSignal): Promise<unknown> {
  return readJson(await fetchBrowserProtectionApi(path, { signal }));
}

async function post(path: string, body: Json): Promise<Json> {
  const response = await fetchBrowserProtectionApi(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const payload = await readJson(response);
  if (!isRecord(payload)) throw new BrowserProtectionApiError("browser_answer_invalid", response.status);
  return payload;
}

export type BrowserAreaData = {
  /** Which browsers Guard answers for. */
  routes: BrowserRoutesRead;
  sessions: BrowserSessionRow[];
  grants: BrowserGrantRow[];
  sites: BrowserSiteRow[];
  drivers: BrowserDriverRow[];
  promptCounts: BrowserPromptCountRow[];
  /** Steps Guard held without asking anyone. A Core without the route lists nothing. */
  holds: BrowserHold[];
  holdsError: string | null;
  /** Passwords Guard types for agents, or null for a Core without the route or a failed read. */
  passwords: SavedPassword[] | null;
  passwordsError: string | null;
  expiredAsks: BrowserExpiredAsk[];
  /** Why the expired asks could not be read, or null. A Core without the route lists nothing. */
  expiredAsksError: string | null;
  connections: BrowserConnectionRow[];
  /** Why the connected drivers could not be read, or null. */
  connectionsError: string | null;
  /** Recent approval identities that matched a profile alias, not a live driver listing. */
  unlistedTools: UnlistedToolRow[];
  /** The sessions of the last 30 days, or null for a Core that keeps none. */
  history: BrowserHistory | null;
  /** Why the sessions could not be read, or null. */
  historyError: string | null;
  unlistedStatus?: "partial" | "unavailable";
};

/** Read a list newer than the page's other ones. Only a Core without the route (404) answers an empty list. */
async function getOptional(path: string, signal?: AbortSignal): Promise<{ present: boolean; payload: unknown; error: string | null }> {
  try {
    const payload = await get(path, signal);
    signal?.throwIfAborted();
    return { present: true, payload, error: null };
  } catch (failure: unknown) {
    // A cancelled read is no answer at all, not a page with one list missing.
    signal?.throwIfAborted();
    if (failure instanceof BrowserProtectionApiError && failure.status === 404) {
      return { present: false, payload: null, error: null };
    }
    return { present: false, payload: null, error: failure instanceof BrowserProtectionApiError ? failure.code : "browser_request_failed" };
  }
}

/** The connected drivers. A list this page cannot read never hides the rest of the page. */
async function getConnections(signal?: AbortSignal): Promise<Pick<BrowserAreaData, "connections" | "connectionsError">> {
  const { present, payload, error } = await getOptional("/v1/browser/drivers/connections", signal);
  if (!present) return { connections: [], connectionsError: error };
  try {
    return { connections: normalizeConnections(payload), connectionsError: null };
  } catch {
    return { connections: [], connectionsError: "browser_answer_invalid" };
  }
}

/** Whether Guard protects each browser. An answer this page cannot read is an error, never "protected". */
async function getRoutes(signal?: AbortSignal): Promise<BrowserRoutesRead> {
  const { present, payload, error } = await getOptional("/v1/browser/routes", signal);
  if (!present) return error === null ? null : { error };
  try {
    return { status: normalizeBrowserRoutes(payload) };
  } catch {
    return { error: "browser_answer_invalid" };
  }
}

function unlistedStatus(
  answer: { present: boolean; error: string | null },
  sample: { partial?: boolean } | null,
): BrowserAreaData["unlistedStatus"] {
  if (answer.error || (answer.present && !sample)) return "unavailable";
  if (sample?.partial) return "partial";
  return undefined;
}

/** The kept sessions. A failed read keeps the section, so it can say why and still offer to forget them. */
function recentSessions(answer: { present: boolean; payload: unknown; error: string | null }): Pick<BrowserAreaData, "history" | "historyError"> {
  if (!answer.present) return { history: null, historyError: answer.error };
  const history = normalizeHistory(answer.payload);
  return { history, historyError: history === null ? "browser_answer_invalid" : null };
}

function savedPasswords(answer: { present: boolean; payload: unknown; error: string | null }): Pick<BrowserAreaData, "passwords" | "passwordsError"> {
  if (!answer.present) return { passwords: null, passwordsError: answer.error };
  const passwords = normalizePasswords(answer.payload);
  return { passwords, passwordsError: passwords === null ? "browser_answer_invalid" : null };
}

export async function fetchBrowserArea(signal?: AbortSignal): Promise<BrowserAreaData> {
  const [sessions, grants, sites, drivers, expiredAsks, connected, unlisted, history, routes, holds, passwords] = await Promise.all([
    get("/v1/browser/sessions", signal),
    get("/v1/browser/grants", signal),
    get("/v1/browser/sites", signal),
    get("/v1/browser/drivers", signal),
    getOptional("/v1/browser/asks/expired", signal),
    getConnections(signal),
    getOptional("/v1/browser/drivers/unlisted", signal),
    getOptional("/v1/browser/history", signal),
    getRoutes(signal),
    getOptional("/v1/browser/holds", signal),
    getOptional("/v1/browser/secrets", signal),
  ]);
  const sample = unlisted.present ? normalizeUnlistedSample(unlisted.payload) : null;
  return {
    routes,
    sessions: normalizeSessions(sessions),
    grants: normalizeGrants(grants),
    sites: normalizeSites(sites),
    drivers: normalizeDrivers(drivers),
    promptCounts: normalizePromptCounts(sites),
    holds: normalizeHolds(holds.payload),
    holdsError: holds.error,
    ...savedPasswords(passwords),
    expiredAsks: normalizeExpiredAsks(expiredAsks.payload),
    expiredAsksError: expiredAsks.error,
    ...connected,
    ...recentSessions(history),
    unlistedTools: sample?.tools ?? [],
    unlistedStatus: unlistedStatus(unlisted, sample),
  };
}

/** Save a report on this device that Guard was wrong to hold a step. It allows nothing. */
export async function reportHold(requestId: string): Promise<void> {
  await post("/v1/browser/holds/wrong", { request_id: requestId });
}

/** Save a password in the system keychain. Guard gives only its name and site back. */
export async function savePassword(wanted: NewPassword): Promise<void> {
  await post("/v1/browser/secrets", { name: wanted.name, site: wanted.site, password: wanted.password, sign_in: wanted.signIn });
}

export async function removePassword(name: string): Promise<void> {
  await post("/v1/browser/secrets/remove", { name });
}

/** Put an expired card back in the queue. Guard does this once per card. */
export async function askAgain(requestId: string): Promise<void> {
  await post("/v1/browser/asks/again", { request_id: requestId });
}

/** The installed driver profiles alone, for the Settings Browser tab. */
export async function fetchBrowserDrivers(): Promise<BrowserDriverRow[]> {
  return normalizeDrivers(await get("/v1/browser/drivers"));
}

/** A change Guard previewed: what it will do and the one-use proof that applies exactly that. */
export type BrowserChangePreview = {
  kind: "revoke" | "forget" | "block" | "history" | "device";
  subject: string;
  /** Nothing to change: the site has nothing remembered, or is already blocked. */
  settled: boolean;
  rowCount: number;
  /** The proof Confirm spends. Forgetting the history needs none, because it changes no decision. */
  challenge: string | null;
  /** The grant id a revoke applies to; the site text a forget or block applies to. */
  body: Json;
};

function challengeOf(payload: Json): string | null {
  return text(payload.challenge);
}

export async function previewRevoke(decisionId: number): Promise<BrowserChangePreview> {
  const payload = await post("/v1/browser/grants/revoke/preview", { decision_id: decisionId });
  const grant = isRecord(payload.grant) ? payload.grant : {};
  return {
    kind: "revoke",
    subject: text(grant.site) ?? text(grant.target) ?? `grant ${decisionId}`,
    settled: false,
    rowCount: 1,
    challenge: challengeOf(payload),
    body: { decision_id: decisionId },
  };
}

export async function previewForget(site: string): Promise<BrowserChangePreview> {
  const payload = await post("/v1/browser/sites/forget/preview", { site });
  return {
    kind: "forget",
    subject: text(payload.site) ?? site,
    settled: payload.nothing_remembered === true,
    rowCount: Array.isArray(payload.rows) ? payload.rows.length : 0,
    challenge: challengeOf(payload),
    body: { site },
  };
}

export async function previewBlock(site: string): Promise<BrowserChangePreview> {
  const payload = await post("/v1/browser/sites/block/preview", { site });
  return {
    kind: "block",
    subject: text(payload.site) ?? site,
    settled: payload.already_blocked === true,
    rowCount: 1,
    challenge: challengeOf(payload),
    body: { site },
  };
}

/** Nothing to ask Guard first: the page already lists what goes. */
export function previewHistory(): BrowserChangePreview {
  return { kind: "history", subject: "the recent sessions", settled: false, rowCount: 0, challenge: null, body: {} };
}

export async function previewDevice(): Promise<BrowserChangePreview> {
  const payload = await post("/v1/browser/forget-device/preview", {});
  return {
    kind: "device",
    subject: "this device",
    settled: false,
    rowCount: whole(payload.grants) ?? 0,
    challenge: challengeOf(payload),
    body: {},
  };
}

const APPLY_PATHS: Record<BrowserChangePreview["kind"], string> = {
  revoke: "/v1/browser/grants/revoke",
  forget: "/v1/browser/sites/forget",
  block: "/v1/browser/sites/block",
  history: "/v1/browser/history/forget",
  device: "/v1/browser/forget-device",
};

/** Applies a preview with its proof. A spent or expired proof answers `browser_proof_invalid`. */
export async function applyBrowserChange(preview: BrowserChangePreview): Promise<Json> {
  if (preview.kind === "history") return post(APPLY_PATHS.history, {});
  if (preview.settled || preview.challenge === null) {
    throw new BrowserProtectionApiError("browser_nothing_to_change", 400);
  }
  return post(APPLY_PATHS[preview.kind], { ...preview.body, proof: preview.challenge });
}
