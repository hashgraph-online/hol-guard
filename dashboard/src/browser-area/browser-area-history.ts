import { isRecord, text, whole, type Json } from "./browser-area-fields";

export type BrowserHistoryStep = { step: string; site: string | null; times: number };

/** One finished or running browser session: verbs, sites, counts and times, and nothing else. */
export type BrowserHistoryRow = {
  session: string;
  harness: string;
  browser: string;
  provider: string | null;
  firstUnix: number;
  lastUnix: number;
  /** One line, such as "Visited 4 sites, typed on 2, 1 download, 0 blocked." */
  summary: string;
  steps: BrowserHistoryStep[];
};

/** The newest sessions, and how many older ones Guard keeps but does not list. */
export type BrowserHistory = { rows: BrowserHistoryRow[]; older: number };

/** Keeps the named fields only. An answer that is not a session list gives null. */
export function normalizeHistory(payload: unknown): BrowserHistory | null {
  if (!isRecord(payload) || !Array.isArray(payload.sessions)) return null;
  const rows = payload.sessions.flatMap((row) => {
    if (!isRecord(row)) return [];
    const session = text(row.session);
    const harness = text(row.harness);
    const summary = text(row.summary);
    const firstUnix = whole(row.first_unix);
    const lastUnix = whole(row.last_unix);
    if (session === null || harness === null || summary === null || firstUnix === null || lastUnix === null) return [];
    const steps = (Array.isArray(row.steps) ? row.steps : []).flatMap((entry) => {
      const step = isRecord(entry) ? text(entry.step) : null;
      const times = isRecord(entry) ? whole(entry.times) : null;
      return step === null || times === null || times < 1 ? [] : [{ step, site: text((entry as Json).site), times }];
    });
    return [{ session, harness, browser: text(row.browser) ?? "unknown", provider: text(row.provider), firstUnix, lastUnix, summary, steps }];
  });
  return { rows, older: Math.max(0, whole(payload.older_sessions) ?? 0) };
}
