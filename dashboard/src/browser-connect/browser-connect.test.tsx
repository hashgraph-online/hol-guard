import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { fetchBrowserProtectionApi } from "../guard-api";
import {
  browserConnectPath,
  BrowserConnectError,
  confirmBrowserConnect,
  normalizePreview,
  parseBrowserConnectPath,
} from "./browser-connect-api";
import { BrowserConnectPage, connectFailureMessage, ReadyBody } from "./browser-connect-page";
import { dashboardSessionScope, sessionScopeCanDecide } from "../dashboard-session-scope";

// The page address names one driver and one AI tool, and nothing else.
assert.deepEqual(parseBrowserConnectPath("/extensions/browser/connect/browser.playwright-mcp/claude-code"), {
  driver: "browser.playwright-mcp",
  harness: "claude-code",
});
for (const other of [
  "/extensions/browser",
  "/extensions/browser/connect/",
  "/extensions/browser/connect/playwright",
  "/extensions/browser/connect/playwright/codex/extra",
  "/extensions/browser/connect/Play%20wright/codex",
  "/extensions/browser/connect/../codex",
]) {
  assert.equal(parseBrowserConnectPath(other), null, other);
}
assert.equal(browserConnectPath({ driver: "playwright", harness: "cursor" }), "/extensions/browser/connect/playwright/cursor");

const answer = {
  driver: { id: "browser.playwright-mcp", label: "Playwright MCP" },
  harness: { id: "codex", label: "Codex" },
  settings_path: "~/.codex/config.toml",
  server_name: "playwright",
  entry: { command: "npx", args: ["-y", "@playwright/mcp@0.0.86", "--isolated"] },
  action: "add",
  connected_as: [],
  problem: null,
  isolated_profile: true,
  before_sha256: "b".repeat(64),
  restart_required: true,
  restart_note: "Restart Codex (start a new agent session) to load the browser tools.",
  challenge: "c1",
};
const preview = normalizePreview(answer);
assert.equal(preview.action, "add");
assert.equal(preview.challenge, "c1");
assert.equal(preview.isolatedProfile, true);
assert.throws(() => normalizePreview({ ...answer, action: "rewrite" }), BrowserConnectError);
assert.throws(() => normalizePreview(null), BrowserConnectError);

const noop = async () => {};
const render = (overrides: Partial<typeof preview>, error: string | null = null, confirmFailed = error !== null) =>
  renderToStaticMarkup(
    createElement(ReadyBody, {
      preview: { ...preview, ...overrides },
      busy: false,
      error,
      confirmFailed,
      onConfirm: noop,
      onReload: noop,
      onCancel: () => {},
    }),
  );

// A writable preview shows the file, the entry, the isolated profile, the restart and one confirm button.
const ready = render({});
assert.match(ready, /~\/\.codex\/config\.toml/);
assert.match(ready, /@playwright\/mcp@0\.0\.86/);
assert.match(ready, /--isolated/);
assert.match(ready, /Isolated\./);
assert.match(ready, /Restart Codex/);
assert.match(ready, /Connect Playwright MCP/);
assert.doesNotMatch(ready, /Review again/);

// A file changed since the preview asks for a fresh review instead of a second try.
const stale = render({}, connectFailureMessage(new BrowserConnectError("settings_changed", 409)));
assert.match(stale, /changed after this preview/);
assert.match(stale, /Review again/);
assert.doesNotMatch(stale, /Connect Playwright MCP/);
// Any failed confirmation spent its challenge, so it also asks for a fresh review.
const failed = render({}, connectFailureMessage(new BrowserConnectError("settings_too_large", 400, "The settings file is too large.")));
assert.match(failed, /Review again/);
assert.doesNotMatch(failed, /Connect Playwright MCP/);
assert.match(connectFailureMessage(new BrowserConnectError("browser_proof_invalid", 403)), /expired or was already used/);
assert.match(connectFailureMessage(new BrowserConnectError("unauthorized", 401)), /Ask the agent for a new one/);

// Already connected and conflicting settings write nothing and offer no confirm button.
const connected = render({ action: "already_connected", connectedAs: ["web"], challenge: null });
assert.match(connected, /Already connected as web/);
assert.doesNotMatch(connected, /<button/);
assert.deepEqual(preview.floatingEntries, []);
assert.equal(preview.pinNote, null);
// A connected entry that lets the version float says how to pin it.
const floatingPreview = normalizePreview({
  ...answer,
  action: "already_connected",
  connected_as: ["web"],
  floating_entries: ["web", 7, ""],
  pin_note: "Pin it by changing the package to `@playwright/mcp@0.0.86` in the entry's arguments.",
  challenge: null,
});
assert.deepEqual(floatingPreview.floatingEntries, ["web"]);
const floating = render(floatingPreview);
assert.match(floating, /not on the version Guard connects/);
assert.match(floating, /@playwright\/mcp@0\.0\.86/);
assert.match(floating, /~\/\.codex\/config\.toml/);
assert.doesNotMatch(floating, /Nothing needs to change/);
assert.doesNotMatch(floating, /<button/);
// An entry pinned by hand that Guard has not recorded offers one confirmation that only records it.
const recordPreview = normalizePreview({ ...answer, action: "already_connected", connected_as: ["web"], records_only: true });
assert.equal(recordPreview.recordsOnly, true);
assert.equal(preview.recordsOnly, false);
const record = render(recordPreview);
assert.match(record, /has not recorded this version yet/);
assert.match(record, /Record this version/);
assert.doesNotMatch(record, /Already connected/);
const conflict = render({ action: "conflict", problem: "The file has a different entry named playwright.", challenge: null });
assert.match(conflict, /different entry named playwright/);
assert.doesNotMatch(conflict, /Connect Playwright MCP/);

// Opened from the Browser area, the page starts on the named AI tool and offers the other two.
const page = renderToStaticMarkup(
  createElement(BrowserConnectPage, { target: { driver: "browser.playwright-mcp", harness: "cursor" }, onNavigate: () => {}, bound: false }),
);
assert.match(page, /aria-current="page"[^>]*>Cursor</);
assert.match(page, />Claude Code</);
assert.match(page, />Codex</);

// Opened from an agent's link, the session reaches one AI tool only, so no switch is offered.
const boundPage = renderToStaticMarkup(
  createElement(BrowserConnectPage, { target: { driver: "browser.playwright-mcp", harness: "cursor" }, onNavigate: () => {}, bound: true }),
);
assert.doesNotMatch(boundPage, /aria-label="AI tool"/);
assert.doesNotMatch(boundPage, />Claude Code</);

// A connect link's session is read as connect-only: it decides no request.
const claims = (body: Record<string, unknown>) =>
  `gld1.${Buffer.from(JSON.stringify(body)).toString("base64url")}.sig`;
const connectSession = claims({ surface: "browser-connect", driver: "browser.playwright-mcp", harness: "cursor", expires_at: "2999-01-01T00:00:00Z" });
assert.deepEqual(dashboardSessionScope(connectSession), {
  kind: "connect",
  driver: "browser.playwright-mcp",
  harness: "cursor",
  expiresAtMs: Date.parse("2999-01-01T00:00:00Z"),
});
assert.equal(sessionScopeCanDecide(dashboardSessionScope(connectSession), "a".repeat(32), Date.now()), false);
assert.equal(dashboardSessionScope(claims({ expires_at: "2999-01-01T00:00:00Z" }))?.kind, "full");

// A preview without a challenge never posts.
await assert.rejects(confirmBrowserConnect({ ...preview, challenge: null }), (error: unknown) => error instanceof BrowserConnectError && error.code === "browser_nothing_to_change");

// The fetch allowlist takes the connect routes and still refuses neighbours.
for (const path of ["/v1/browser/drivers/connect/apply", "/v1/browser/drivers/connections/x", "/v1/browser/drivers/connect?x=1"]) {
  await assert.rejects(fetchBrowserProtectionApi(path), /Invalid browser protection API path/, path);
}

// A confirmation answers whether Guard recorded the driver version, and a
// record-only confirmation that could not record says so.
{
  const storage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  const hadWindow = "window" in globalThis;
  const previousWindow = (globalThis as { window?: unknown }).window;
  Object.defineProperty(globalThis, "window", { configurable: true, value: {
    location: { origin: "http://localhost:4174", pathname: "/", search: "", hash: "" },
    sessionStorage: storage, localStorage: storage,
  } });
  const previousFetch = globalThis.fetch;
  try {
    for (const recorded of [true, false]) {
      globalThis.fetch = async () => new Response(JSON.stringify({ connected: true, driver_recorded: recorded }), { status: 200 });
      assert.deepEqual(await confirmBrowserConnect(preview), { driverRecorded: recorded });
    }
    globalThis.fetch = async () => new Response(
      JSON.stringify({ error: "driver_not_recorded", message: "Guard could not record the driver version. Try again in a moment." }),
      { status: 503 },
    );
    const refused = await confirmBrowserConnect(preview).then(() => null, (error: unknown) => error);
    assert.ok(refused instanceof BrowserConnectError);
    assert.equal(refused.code, "driver_not_recorded");
    assert.equal(connectFailureMessage(refused), "Guard could not record the driver version. Try again in a moment.");
  } finally {
    globalThis.fetch = previousFetch;
    if (hadWindow) Object.defineProperty(globalThis, "window", { configurable: true, value: previousWindow });
    else delete (globalThis as { window?: unknown }).window;
  }
}

console.log("browser-connect tests passed");
