import { fetchBrowserProtectionApi } from "../guard-api";
import { BrowserProtectionApiError } from "./browser-area-api";

export type BrowserLiveState = "running" | "paused" | "stopped";

/** One step Guard let through, or one ask still waiting: a fixed verb, a site and a time. */
export type BrowserLiveStep = { verb: string; site: string | null; atMs: number | null };

/** One agent session using a browser, as `/v1/browser/live` lists it. It carries no page text and no typed text. */
export type BrowserLiveSession = {
  session: string;
  harness: string;
  browser: string;
  /** Who runs the browser, when it does not run on this computer. */
  provider?: string | null;
  state: BrowserLiveState;
  /** Why a paused session is paused: the person paused it, or it asked too often. */
  cause: "user" | "ask-cap" | null;
  /** The site that caused most of the asks behind the pause. */
  site: string | null;
  readSites: string[];
  actSites: string[];
  actions: BrowserLiveStep[];
  asks: BrowserLiveStep[];
};

type Json = Record<string, unknown>;

/** The most steps the strip shows, the same number Guard keeps. */
export const MAX_LIVE_ACTIONS = 20;

function isRecord(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

function texts(value: unknown): string[] {
  return Array.isArray(value) ? value.flatMap((entry) => text(entry) ?? []) : [];
}

/** Steps carry a unix time; asks carry the approval's own timestamp. */
function timeMs(value: unknown): number | null {
  if (typeof value === "number" && Number.isSafeInteger(value)) return value * 1000;
  const parsed = typeof value === "string" ? Date.parse(value) : Number.NaN;
  return Number.isNaN(parsed) ? null : parsed;
}

function steps(value: unknown): BrowserLiveStep[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((row) => {
    const verb = isRecord(row) ? text(row.verb) : null;
    return verb === null ? [] : [{ verb, site: text(row.site), atMs: timeMs(row.at) }];
  });
}

/** Reads the strip's rows. Only the named fields are kept, and a row without a session, app or state is dropped. */
export function normalizeLiveSessions(payload: unknown): BrowserLiveSession[] {
  if (!isRecord(payload) || !Array.isArray(payload.sessions)) {
    throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  }
  return payload.sessions.flatMap((row: unknown) => {
    if (!isRecord(row)) return [];
    const session = text(row.session);
    const harness = text(row.harness);
    const state = row.state === "running" || row.state === "paused" || row.state === "stopped" ? row.state : null;
    if (session === null || harness === null || state === null) return [];
    return [
      {
        session,
        harness,
        browser: text(row.browser) ?? "unknown",
        provider: text(row.provider),
        state,
        cause: row.cause === "user" || row.cause === "ask-cap" ? row.cause : null,
        site: text(row.site),
        readSites: texts(row.read_sites),
        actSites: texts(row.act_sites),
        actions: steps(row.actions).slice(0, MAX_LIVE_ACTIONS),
        asks: steps(row.asks),
      },
    ];
  });
}

async function answer(response: Response): Promise<Json> {
  const payload: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    throw new BrowserProtectionApiError((isRecord(payload) && text(payload.error)) || "browser_request_failed", response.status);
  }
  if (!isRecord(payload)) throw new BrowserProtectionApiError("browser_answer_invalid", response.status);
  return payload;
}

/** The live sessions. A failed read throws, so the page can say so. */
export async function fetchLiveSessions(): Promise<BrowserLiveSession[]> {
  return normalizeLiveSessions(await answer(await fetchBrowserProtectionApi("/v1/browser/live")));
}

export type BrowserLiveControl =
  | { action: "pause" | "continue" | "stop"; session: string }
  | { action: "stop"; all: true };

export type BrowserLiveControlResult = { grantsLeft: number };

/** Pauses, continues or stops one session, or stops all of them. */
export async function controlLive(control: BrowserLiveControl): Promise<BrowserLiveControlResult> {
  const payload = await answer(
    await fetchBrowserProtectionApi("/v1/browser/live/control", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(control),
    }),
  );
  return { grantsLeft: typeof payload.grants_left === "number" ? payload.grants_left : 0 };
}
