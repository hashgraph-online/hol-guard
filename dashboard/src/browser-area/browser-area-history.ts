export type BrowserHistoryStep = { step: string; site: string | null; times: number };

/** One finished or running browser session: verbs, sites, counts and times, and nothing else. */
export type BrowserHistoryRow = {
  session: string;
  harness: string;
  browser: string;
  provider: string | null;
  firstUnix: number;
  lastUnix: number;
  /** One line, such as "Visited 4 sites, typed on 2, downloaded 1 file, 0 blocked." */
  summary: string;
  steps: BrowserHistoryStep[];
};

type Json = Record<string, unknown>;

function isRecord(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

function whole(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) ? value : null;
}

/** Keeps the named fields only. A Core without the route lists nothing. */
export function normalizeHistory(payload: unknown): BrowserHistoryRow[] {
  if (!isRecord(payload) || !Array.isArray(payload.sessions)) return [];
  return payload.sessions.flatMap((row) => {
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
}
