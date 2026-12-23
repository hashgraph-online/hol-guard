import { requestJson, type CommandActivityTransport } from "./command-activity-api";

/** One harness row of the friction report. */
export interface FrictionHarnessRow {
  harness: string;
  toolCalls: number;
  asks: number;
  asksPerThousandToolCalls: number | null;
  reissueRoundTrips: number;
}

/** Calls and asks on one side of the sandbox switch. */
export interface FrictionRungSide {
  toolCalls: number;
  asks: number;
  asksPerThousandToolCalls: number | null;
}

/** The two numbers the sandbox switch is judged by: rung 0 against any higher rung. */
export interface FrictionByRung {
  sandboxOff: FrictionRungSide;
  sandboxOn: FrictionRungSide;
}

/** The parts of `hol-guard metrics --json` the dashboard shows. */
export interface FrictionMetrics {
  days: number;
  windowFullyRetained: boolean;
  asks: number;
  toolCalls: number;
  asksPerThousandToolCalls: number | null;
  reissueRoundTrips: number;
  harnesses: FrictionHarnessRow[];
  byRung: FrictionByRung | null;
  containedRuns: {
    finished: number;
    p50Ms: number | null;
    p95Ms: number | null;
    capturedRuns: number;
    boxInducedFailures: number;
    boxInducedFailureRate: number | null;
  };
}

const MAX_HARNESS_ROWS = 50;
const HARNESS_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;

function record(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`Invalid friction metrics ${label}`);
  }
  return value as Record<string, unknown>;
}

function count(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Invalid friction metrics ${label}`);
  }
  return value;
}

function rate(value: unknown, label: string): number | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new Error(`Invalid friction metrics ${label}`);
  }
  return value;
}

function harnessRow(value: unknown): FrictionHarnessRow | null {
  const row = record(value, "harness row");
  if (row.excludedFromSummary === true) return null;
  if (typeof row.harness !== "string" || !HARNESS_NAME.test(row.harness)) return null;
  return {
    harness: row.harness,
    toolCalls: count(row.toolCalls, "tool calls"),
    asks: count(row.asks, "asks"),
    asksPerThousandToolCalls: rate(row.asksPerThousandToolCalls, "ask rate"),
    reissueRoundTrips: count(row.reissueRoundTrips ?? 0, "re-issues"),
  };
}

function rungSide(value: unknown, label: string): FrictionRungSide {
  const side = record(value, label);
  return {
    toolCalls: count(side.toolCalls, `${label} tool calls`),
    asks: count(side.asks, `${label} asks`),
    asksPerThousandToolCalls: rate(side.asksPerThousandToolCalls, `${label} ask rate`),
  };
}

/** Null when the daemon is older than the split or could not read the timeline. */
function byRung(value: unknown): FrictionByRung | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const split = value as Record<string, unknown>;
  return {
    sandboxOff: rungSide(split.sandboxOff, "sandbox-off"),
    sandboxOn: rungSide(split.sandboxOn, "sandbox-on"),
  };
}

/** Keeps only the aggregate counts the panel renders; anything else is dropped. */
export function normalizeFrictionMetrics(value: unknown): FrictionMetrics {
  const body = record(value, "payload");
  if (body.schema !== "guard-friction-metrics.v1" || body.status !== "ok") {
    throw new Error("Invalid friction metrics payload");
  }
  const window = record(body.window, "window");
  const retention = record(body.retention, "retention");
  const inWindow = record(body.inWindow, "window counts");
  const summary = record(inWindow.summary, "summary");
  const contained = record(inWindow.containedRuns, "contained runs");
  const duration = record(contained.durationMs, "duration");
  const denials = record(contained.denials, "denials");
  const rows = Array.isArray(inWindow.harnesses) ? inWindow.harnesses : [];
  return {
    days: count(window.days, "days"),
    windowFullyRetained: retention.windowFullyRetained === true,
    asks: count(summary.asks, "asks"),
    toolCalls: count(summary.toolCalls, "tool calls"),
    asksPerThousandToolCalls: rate(summary.asksPerThousandToolCalls, "ask rate"),
    reissueRoundTrips: count(summary.reissueRoundTrips ?? 0, "re-issues"),
    harnesses: rows
      .slice(0, MAX_HARNESS_ROWS)
      .map(harnessRow)
      .filter((row): row is FrictionHarnessRow => row !== null),
    byRung: byRung(inWindow.byRung),
    containedRuns: {
      finished: count(contained.finished, "finished runs"),
      p50Ms: rate(duration.p50, "p50"),
      p95Ms: rate(duration.p95, "p95"),
      capturedRuns: count(denials.capturedRuns, "captured runs"),
      boxInducedFailures: count(denials.boxInducedFailures, "box-induced failures"),
      boxInducedFailureRate: rate(denials.boxInducedFailureRate, "box-induced failure rate"),
    },
  };
}

export const FRICTION_WINDOW_DAYS = [7, 30, 90] as const;
export type FrictionWindowDays = (typeof FRICTION_WINDOW_DAYS)[number];

export async function fetchFrictionMetrics(
  days: FrictionWindowDays,
  signal: AbortSignal | undefined,
  transport: CommandActivityTransport,
): Promise<FrictionMetrics> {
  if (!FRICTION_WINDOW_DAYS.includes(days)) throw new Error("Invalid friction metrics window");
  return normalizeFrictionMetrics(await requestJson(`/v1/metrics/friction?days=${days}`, { signal }, transport));
}

/** "1.2 s" or "340 ms"; a dash when no run finished. */
export function formatRunDuration(ms: number | null): string {
  if (ms === null) return "–";
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.round(ms)} ms`;
}

/** "12.5%"; "n/a" when no run's denials were captured. */
export function formatShare(share: number | null): string {
  if (share === null) return "n/a";
  return `${(share * 100).toFixed(1).replace(/\.0$/, "")}%`;
}
