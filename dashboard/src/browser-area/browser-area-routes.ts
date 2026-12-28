import { BrowserProtectionApiError } from "./browser-area-api";
import { isRecord, text, whole } from "./browser-area-fields";
import type { BrowserHeroSummary } from "./browser-area-model";

/** Mirrors `State` in `browser_route_status.rs`. */
export type BrowserRouteState = "protected" | "ready" | "not_protected" | "off";

/** One browser an AI tool can drive, and what Guard knows about it. */
export type BrowserRouteRow = {
  harness: string;
  harnessName: string;
  driver: string;
  driverName: string;
  state: BrowserRouteState;
  reason: string | null;
  fix: { label: string; command: string | null } | null;
  lastAnsweredUnix: number | null;
  version: string | null;
};

export type BrowserRoutes = { state: string; headline: string; routes: BrowserRouteRow[] };

/** What the page could read: the status, why it could not, or null for a Core without it. */
export type BrowserRoutesRead = { status: BrowserRoutes } | { error: string } | null;

const STATES: readonly BrowserRouteState[] = ["protected", "ready", "not_protected", "off"];

function routeRow(row: unknown): BrowserRouteRow {
  const state = isRecord(row) ? STATES.find((candidate) => candidate === row.state) : undefined;
  const harness = isRecord(row) ? text(row.harness) : null;
  const driver = isRecord(row) ? text(row.driver) : null;
  // A row this page cannot read is never dropped: it could be the one that is not protected.
  if (!isRecord(row) || state === undefined || harness === null || driver === null) {
    throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  }
  const label = isRecord(row.fix) ? text(row.fix.label) : null;
  return {
    harness,
    harnessName: text(row.harness_name) ?? harness,
    driver,
    driverName: text(row.driver_name) ?? driver,
    state,
    reason: text(row.reason),
    fix: label === null || !isRecord(row.fix) ? null : { label, command: text(row.fix.command) },
    lastAnsweredUnix: whole(row.last_answered_unix),
    version: text(row.version),
  };
}

export function normalizeBrowserRoutes(payload: unknown): BrowserRoutes {
  const headline = isRecord(payload) ? text(payload.headline) : null;
  const state = isRecord(payload) ? text(payload.state) : null;
  if (!isRecord(payload) || headline === null || state === null || !Array.isArray(payload.routes)) {
    throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  }
  return { state, headline, routes: payload.routes.map(routeRow) };
}

const day = (unix: number): string => new Date(unix * 1000).toISOString().slice(0, 10);

/** The state in words. *Protected* names the day Guard last checked a step. */
export function routeStateLabel(row: BrowserRouteRow): string {
  switch (row.state) {
    case "protected":
      return row.lastAnsweredUnix === null
        ? "Protected"
        : `Protected, last checked a step on ${day(row.lastAnsweredUnix)}`;
    case "ready":
      return row.lastAnsweredUnix === null
        ? "Ready, no browser step seen yet"
        : `Set up, not checked since. Last checked a step on ${day(row.lastAnsweredUnix)}`;
    case "not_protected":
      return "Not protected";
    case "off":
      return "Off by your choice";
  }
}

/** When Guard last answered a step from this route, to the minute. */
export function lastAnswered(row: BrowserRouteRow): string {
  if (row.lastAnsweredUnix === null) return "no step yet";
  return `${new Date(row.lastAnsweredUnix * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/** A browser Guard does not protect, or a status it cannot read, outranks what the page opens with. */
export function withRouteStatus(summary: BrowserHeroSummary, read: BrowserRoutesRead): BrowserHeroSummary {
  if (read === null) return summary;
  if ("error" in read) {
    return {
      ...summary,
      tone: "review",
      badge: "Status not known",
      title: "Guard could not read its browser status.",
      detail: "Reload to try again. If it stays, run hol-guard doctor.",
    };
  }
  // A choice to turn Guard off warns of nothing, but the page must not say that Guard is ready.
  if (read.status.state === "off") {
    return {
      ...summary,
      tone: "review",
      badge: "Off by your choice",
      title: read.status.headline,
      detail: "Guard does not stop browser steps in these AI tools. Browsers your AI tools use shows which ones.",
    };
  }
  if (read.status.state === "none") {
    // Nothing to protect is not trouble, but the page must not say that Guard watches a browser.
    return summary.tone === "clear"
      ? { ...summary, title: read.status.headline, detail: "Guard checks browser steps once an AI tool with a browser is set up." }
      : summary;
  }
  if (read.status.state === "on") {
    // Green needs a step that Guard answered here. A word in the answer is not enough.
    const answered = read.status.routes.some((row) => row.state === "protected" && row.lastAnsweredUnix !== null);
    return answered && summary.tone === "clear" ? { ...summary, title: read.status.headline } : summary;
  }
  if (read.status.state === "ready") {
    // No answer shows that a route works now, so the page must not say what Guard does for one.
    return summary.tone === "clear"
      ? { ...summary, title: read.status.headline, detail: "Browsers your AI tools use shows when Guard last checked a step in each one." }
      : summary;
  }
  if (read.status.state !== "attention" && read.status.state !== "stopped") return summary;
  return {
    ...summary,
    tone: "review",
    badge: "Needs a step from you",
    title: read.status.headline,
    detail:
      read.status.routes.length === 0
        ? "Run hol-guard doctor to find out why."
        : "See which browser it is and what to do under Browsers your AI tools use.",
  };
}
