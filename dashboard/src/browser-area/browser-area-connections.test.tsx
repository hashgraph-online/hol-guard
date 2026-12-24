import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { normalizeConnections } from "./browser-area-connections";
import { ConnectionsSection } from "./browser-area-connections-section";
import { BrowserProtectionApiError, fetchBrowserArea } from "./browser-area-api";

const base = { driver: "browser.playwright-mcp", settings_path: "/settings/example", action: "already_connected", connected: true };
const rows = normalizeConnections({
  connections: [
    { ...base, harness: "codex", harness_label: "Codex", protocol_protection: { state: "on", reason: "Guard starts it." } },
    { ...base, harness: "cursor", harness_label: "Cursor", protocol_protection: { state: "off", reason: "Run the install command." } },
    { ...base, harness: "claude-code", harness_label: "Claude Code", protocol_protection: { state: "not_available", reason: "Not yet." } },
    { ...base, harness: "codex", protocol_protection: null },
    { ...base, harness: "codex", protocol_protection: { state: "maybe" } },
    { ...base, harness: "codex" },
    {
      ...base,
      action: "unreadable",
      connected: false,
      harness: "opencode",
      protocol_protection: null,
      problem: "Synthetic private settings detail",
      settings_path: "/synthetic/private-settings.fixture",
    },
  ],
});

// Only a state the runtime names is shown; an older Core's rows carry none.
assert.deepEqual(rows.map((row) => row.protection), ["on", "off", "not_available", "unknown"]);
assert.throws(
  () => normalizeConnections({}),
  (error: unknown) => error instanceof BrowserProtectionApiError && error.code === "browser_answer_invalid",
);

const section = (connections: typeof rows, loadError: string | null, density: "simple" | "advanced") =>
  renderToStaticMarkup(createElement(ConnectionsSection, { connections, loadError, density }));
const markup = section(rows, null, "simple");
assert.match(markup, /Playwright MCP in Codex/);
assert.match(markup, /Protocol protection: on/);
assert.match(markup, /Protocol protection: off/);
assert.match(markup, /Run the install command\./);
assert.match(markup, /Protocol protection: not available/);
// Only Firefox and WebKit are named as the reason; an AI tool Guard cannot sit behind is not.
assert.doesNotMatch(markup, /not available for this browser/);
const firefox = normalizeConnections({
  connections: [{ ...base, harness: "codex", protocol_protection: { state: "not_available", missing_for: "browser", reason: "Guard checks the tool calls only." } }],
});
assert.match(section(firefox, null, "simple"), /Protocol protection: not available for this browser/);
assert.match(markup, /Protocol protection is unknown for those drivers/);
assert.doesNotMatch(section(rows, null, "advanced"), /private-settings|Synthetic private settings detail/);
assert.match(section(rows.filter((row) => row.protection === "unknown"), null, "simple"), /could not read some driver settings/);
assert.doesNotMatch(markup, /settings\/example/);
assert.match(section(rows, null, "advanced"), /settings\/example/);

// Nothing connected shows nothing; a failed read says so instead of looking empty.
assert.equal(section([], null, "simple"), "");
assert.match(section([], "browser_request_failed", "simple"), /could not read which drivers are connected/);

const originalFetch = globalThis.fetch;
const originalWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
Object.defineProperty(globalThis, "window", {
  configurable: true,
  value: { location: { origin: "https://dashboard.example.test", pathname: "/", search: "", hash: "" } },
});
try {
  for (const response of [
    { status: 200, body: "null", error: "browser_answer_invalid" },
    { status: 200, body: "{malformed", error: "browser_answer_invalid" },
    { status: 200, body: '{"connections":[]}', error: null },
    { status: 404, body: null, error: null },
    { status: 503, body: '{"code":"browser_request_failed"}', error: "browser_request_failed" },
  ]) {
    globalThis.fetch = async (input) => String(input).endsWith("/v1/browser/drivers/connections")
      ? new Response(response.body, { status: response.status })
      : Response.json({ sessions: [], grants: [], sites: [], drivers: [], prompt_counts: [], asks: [] });
    const page = await fetchBrowserArea();
    assert.deepEqual(page.connections, []);
    assert.equal(page.connectionsError, response.error);
  }
  for (const response of [
    { status: 200, body: "null", error: "browser_answer_invalid" },
    { status: 200, body: '{"sessions":[],"older_sessions":0}', error: null },
    { status: 404, body: null, error: null },
    { status: 503, body: '{"code":"browser_request_failed"}', error: "browser_request_failed" },
  ]) {
    globalThis.fetch = async (input) => String(input).endsWith("/v1/browser/history")
      ? new Response(response.body, { status: response.status })
      : Response.json({ sessions: [], grants: [], sites: [], drivers: [], prompt_counts: [], asks: [], connections: [] });
    const page = await fetchBrowserArea();
    assert.equal(page.historyError, response.error);
    assert.equal(page.history === null, response.status !== 200 || response.error !== null);
  }
  globalThis.fetch = async (input) => String(input).endsWith("/v1/browser/drivers/unlisted")
    ? Response.json({ tools: [{ driver: "browser.example-driver", tool: "hover_card", asks: 3 }], sampled: 3, partial: false })
    : Response.json({ sessions: [], grants: [], sites: [], drivers: [], prompt_counts: [], asks: [], connections: [] });
  assert.equal((await fetchBrowserArea()).unlistedTools.length, 1, "unlisted tools must reach the page");
} finally {
  globalThis.fetch = originalFetch;
  if (originalWindow) Object.defineProperty(globalThis, "window", originalWindow);
  else Reflect.deleteProperty(globalThis, "window");
}

console.log("browser-area-connections tests passed");
