import { fetchBrowserProtectionApi } from "../guard-api";
import { BrowserProtectionApiError, readJson } from "./browser-area-api";
import { isRecord, text, type Json } from "./browser-area-fields";

export type BrowserLiveState = "running" | "paused" | "stopped";

/** One step Guard let through, or one ask still waiting: a fixed verb, a site and a time. */
export type BrowserLiveStep = { verb: string; site: string | null; atMs: number | null };

const TURN_REASONS = ["second-factor", "passkey", "company-login", "captcha"] as const;

/** The step Guard asked the person to do in the agent's browser. The agent sees nothing until it ends. */
export type BrowserPersonTurn = { id: string; reason: (typeof TURN_REASONS)[number] | null; site: string | null };

/** Guard's question after a sign-in: may agents stay signed in on this site? "keeping" and "failed" follow a yes. */
/** `id` names this offer, so an answer never reaches a later one for another site. */
export type BrowserSignInOffer = { id: string; site: string; state: "offered" | "keeping" | "failed" };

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
  /** The person's turn in this browser, or null while it is the agent's. */
  turn: BrowserPersonTurn | null;
  offer: BrowserSignInOffer | null;
  readSites: string[];
  actSites: string[];
  actions: BrowserLiveStep[];
  asks: BrowserLiveStep[];
};

/** The most steps the strip shows, the same number Guard keeps. */
export const MAX_LIVE_ACTIONS = 20;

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

/** A turn with a reason this page does not know is still a turn. One without an id could not be given back. */
function personTurn(value: unknown): BrowserPersonTurn | null {
  const id = isRecord(value) ? text(value.id) : null;
  if (!isRecord(value) || id === null) return null;
  return { id, reason: TURN_REASONS.find((reason) => reason === value.reason) ?? null, site: text(value.site) };
}

function signInOffer(value: unknown): BrowserSignInOffer | null {
  if (!isRecord(value)) return null;
  const id = text(value.id);
  const site = text(value.site);
  const state = value.state === "offered" || value.state === "keeping" || value.state === "failed" ? value.state : null;
  return id === null || site === null || state === null ? null : { id, site, state };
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
        turn: personTurn(row.turn),
        offer: signInOffer(row.offer),
        readSites: texts(row.read_sites),
        actSites: texts(row.act_sites),
        actions: steps(row.actions).slice(0, MAX_LIVE_ACTIONS),
        asks: steps(row.asks),
      },
    ];
  });
}

async function answer(response: Response): Promise<Json> {
  const payload = await readJson(response);
  if (!isRecord(payload)) throw new BrowserProtectionApiError("browser_answer_invalid", response.status);
  return payload;
}

/** The live sessions. A failed read throws, so the page can say so. */
export async function fetchLiveSessions(): Promise<BrowserLiveSession[]> {
  return normalizeLiveSessions(await answer(await fetchBrowserProtectionApi("/v1/browser/live")));
}

export type BrowserLiveControl =
  | { action: "pause" | "continue" | "stop"; session: string }
  | { action: "give-back"; session: string; turn: string }
  | { action: "keep" | "no-keep"; session: string; offer: string }
  | { action: "stop"; all: true };

export type BrowserLiveControlResult = { grantsLeft: number };

/** Pauses, continues or stops one session, ends the person's turn in it, answers its sign-in offer, or stops all of them. */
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
