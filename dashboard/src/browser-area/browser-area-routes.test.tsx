import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { fetchBrowserProtectionApi } from "../guard-api";
import { BrowserProtectionApiError } from "./browser-area-api";
import { browserHeroSummary } from "./browser-area-model";
import { normalizeBrowserRoutes, withRouteStatus, type BrowserRoutesRead } from "./browser-area-routes";
import { RoutesSection } from "./browser-area-routes-section";

const base = { harness: "claude-code", harness_name: "Claude Code", driver: "browser.example", driver_name: "Example browser", reason: null, fix: null, last_answered_unix: null, version: null };
const answer = (state: string, routes: unknown[]) => ({ state, headline: "Headline from Guard.", routes });
const read = (state: string, routes: unknown[]): BrowserRoutesRead => ({ status: normalizeBrowserRoutes(answer(state, routes)) });
const section = (value: BrowserRoutesRead, density: "simple" | "developer" = "simple") =>
  renderToStaticMarkup(createElement(RoutesSection, { read: value, density }));

const removed = { ...base, state: "not_protected", reason: "Guard is not set up in Claude Code.", fix: { label: "Set up Guard in Claude Code", command: "hol-guard install claude-code" } };
const all = read("attention", [
  { ...base, state: "protected", last_answered_unix: 1_750_000_000, version: "9.9.9" },
  { ...base, driver: "browser.second", state: "ready" },
  { ...removed, driver: "browser.third" },
  { ...base, driver: "browser.fourth", state: "off", reason: "You turned Guard off in Claude Code." },
]);
const markup = section(all);
assert.match(markup, /Headline from Guard\./);
assert.match(markup, /Protected, last checked a step on 2025-06-15/);
assert.match(markup, /Ready, no browser step seen yet/);
assert.match(markup, /Off by your choice/);
assert.match(markup, /hol-guard install claude-code/);
assert.equal(markup.match(/<button/g)?.length, 1, "only the route that needs a step has a button");
assert.match(section(all, "developer"), /9\.9\.9/);
// The time and the version are two facts, each under its own name.
assert.match(section(all, "developer"), /2025-06-15 15:06 UTC/);
assert.match(section(all, "developer"), /Guard version that answered/);

// An earlier answer is history: the row gives its date and does not say that the browser is protected.
const earlier = section(read("ready", [{ ...base, state: "ready", last_answered_unix: 1_750_000_000, version: "9.9.8" }]));
assert.match(earlier, /Set up, not checked since\. Last checked a step on 2025-06-15/);
assert.doesNotMatch(earlier, /Protected|text-brand-green-text/);

// A tool turned off on purpose, or one not used yet, asks for nothing and is not green.
const quiet = section(read("off", [{ ...base, state: "off" }, { ...base, driver: "browser.second", state: "ready" }]));
assert.doesNotMatch(quiet, /<button|text-brand-attention-text|text-brand-green-text/);

// A step a page cannot offer as a command is named, not shown as a dead button.
const noCommand = section(read("attention", [{ ...removed, fix: { label: "Remove the switch, then restart Claude Code" } }]));
assert.match(noCommand, /Remove the switch, then restart Claude Code\./);
assert.doesNotMatch(noCommand, /<button/);

// An unreadable row fails the whole answer: dropping it could hide the one that is not protected.
for (const broken of [null, {}, answer("on", [{ ...base, state: "maybe" }]), answer("on", [null]), { ...answer("on", []), headline: "" }]) {
  assert.throws(() => normalizeBrowserRoutes(broken), BrowserProtectionApiError);
}
assert.match(section({ error: "browser_answer_invalid" }), /could not read its browser status/);
assert.doesNotMatch(section({ error: "browser_answer_invalid" }), /checks each step before it runs/);
assert.equal(section(null), "");
for (const state of ["none", "on", "off", "ready"]) assert.equal(section(read(state, [])), "");
// Trouble that names no browser still says what is wrong and what to run.
for (const state of ["attention", "stopped"]) {
  assert.match(section(read(state, [])), /Headline from Guard\..*hol-guard doctor/s);
}

const idle = browserHeroSummary({ sites: [], sessions: [], grants: [] });
assert.equal(withRouteStatus(idle, null), idle);
assert.equal(withRouteStatus(idle, read("on", [])), idle);
// The headline says "on" only when Guard answered a step from that browser.
assert.equal(withRouteStatus(idle, read("on", [{ ...base, state: "protected" }])), idle);
assert.equal(withRouteStatus(idle, read("on", [{ ...base, state: "ready", last_answered_unix: 1_790_000_000 }])), idle);
const answeredHere = read("on", [{ ...base, state: "protected", last_answered_unix: 1_790_000_000 }]);
assert.equal(withRouteStatus(idle, answeredHere).title, "Headline from Guard.");
assert.equal(withRouteStatus(idle, answeredHere).tone, "clear");
// With only earlier answers, the page says what is known and does not promise a check.
const readyHere = withRouteStatus(idle, read("ready", [{ ...base, state: "ready", last_answered_unix: 1_750_000_000 }]));
assert.equal(readyHere.title, "Headline from Guard.");
assert.doesNotMatch(readyHere.detail, /Guard asks/);
const waiting = { ...idle, tone: "review" as const };
assert.equal(withRouteStatus(waiting, answeredHere), waiting);
assert.equal(withRouteStatus(idle, all).tone, "review");
assert.equal(withRouteStatus(idle, all).title, "Headline from Guard.");
// With no browser found, the page says so instead of what Guard would do for one.
assert.equal(withRouteStatus(idle, read("none", [])).title, "Headline from Guard.");
assert.equal(withRouteStatus(waiting, read("none", [])), waiting);
assert.equal(withRouteStatus(idle, read("stopped", [])).tone, "review");
assert.match(withRouteStatus(idle, read("attention", [])).detail, /hol-guard doctor/);
assert.match(withRouteStatus(idle, all).detail, /under Browsers your AI tools use/);
const off = withRouteStatus(idle, read("off", [{ ...base, state: "off" }]));
assert.equal(off.badge, "Off by your choice");
assert.equal(off.title, "Headline from Guard.");
assert.notEqual(off.badge, idle.badge);
assert.equal(withRouteStatus(idle, { error: "browser_request_failed" }).tone, "review");

// The page's own list of paths must hold the route, or every answer becomes "could not read".
const originalFetch = globalThis.fetch;
Object.defineProperty(globalThis, "window", {
  configurable: true,
  value: { location: { origin: "http://127.0.0.1:4455", pathname: "/", search: "", hash: "" } },
});
try {
  globalThis.fetch = async () => Response.json({});
  assert.equal((await fetchBrowserProtectionApi("/v1/browser/routes")).status, 200);
  assert.equal((await fetchBrowserProtectionApi("/v1/browser/holds")).status, 200);
  assert.equal((await fetchBrowserProtectionApi("/v1/browser/weekly-note")).status, 200);
  assert.equal((await fetchBrowserProtectionApi("/v1/browser/holds/wrong", { method: "POST" })).status, 200);
  assert.equal((await fetchBrowserProtectionApi("/v1/browser/secrets")).status, 200);
  assert.equal((await fetchBrowserProtectionApi("/v1/browser/secrets/remove", { method: "POST" })).status, 200);
  assert.equal((await fetchBrowserProtectionApi("/v1/browser/signed-in")).status, 200);
  assert.equal((await fetchBrowserProtectionApi("/v1/browser/signed-in/forget", { method: "POST" })).status, 200);
  await assert.rejects(fetchBrowserProtectionApi("/v1/browser/signed-in/x"), /Invalid browser protection API path/);
  await assert.rejects(fetchBrowserProtectionApi("/v1/browser/secrets/x"), /Invalid browser protection API path/);
  await assert.rejects(fetchBrowserProtectionApi("/v1/browser/holds/x"), /Invalid browser protection API path/);
  await assert.rejects(fetchBrowserProtectionApi("/v1/browser/routes/x"), /Invalid browser protection API path/);
} finally {
  globalThis.fetch = originalFetch;
  Reflect.deleteProperty(globalThis, "window");
}

console.log("browser-area routes tests passed");
