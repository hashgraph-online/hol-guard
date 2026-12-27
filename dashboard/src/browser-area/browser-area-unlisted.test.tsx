import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { normalizeUnlistedSample, normalizeUnlistedTools, unlistedToolsReport } from "./browser-area-unlisted";
import { UnlistedToolsSection } from "./browser-area-unlisted-section";
import { fetchBrowserArea } from "./browser-area-api";
import { fetchBrowserProtectionApi } from "../guard-api";

const rows = normalizeUnlistedTools({
  tools: [
    { driver: "browser.playwright-mcp", tool: "browser_zap", asks: 2, url: "https://private.example.test/" },
    { driver: "browser.chrome-devtools-mcp", tool: "new_idea", asks: 1 },
    { driver: "browser.playwright-mcp", tool: "open https://private.example.test", asks: 1 },
    { driver: "company-internal", tool: "browser_zap", asks: 1 },
    { driver: "browser.playwright-mcp", tool: "browser_zero", asks: 0 },
    null,
  ],
});
assert.deepEqual(rows, [
  { driver: "browser.playwright-mcp", tool: "browser_zap", asks: 2 },
  { driver: "browser.chrome-devtools-mcp", tool: "new_idea", asks: 1 },
]);
assert.deepEqual(normalizeUnlistedTools(null), []);

const report = unlistedToolsReport(rows);
assert.equal(
  report,
  "Unlisted tool identities in recent HOL Guard approvals\nProfile alias matches, not verified driver provenance.\n\n- browser.playwright-mcp: 2 approval requests\n- browser.chrome-devtools-mcp: 1 approval request",
);

const markup = renderToStaticMarkup(createElement(UnlistedToolsSection, { tools: rows }));
assert.match(markup, /Copy the report preview to clipboard/);
assert.match(markup, /Matched Playwright MCP profile, 2 approval requests/);
assert.match(markup, /may contain private identifiers/);
assert.doesNotMatch(report, /browser_zap|new_idea/);
assert.match(unlistedToolsReport(rows, true, true), /browser_zap.*2 approval requests/);
assert.match(unlistedToolsReport(rows, true, true), /Partial sample/);
assert.doesNotMatch(markup, /private\.example/);
assert.equal(renderToStaticMarkup(createElement(UnlistedToolsSection, { tools: [] })), "");

assert.deepEqual(normalizeUnlistedSample({ tools: rows, sampled: 3, partial: true }), { tools: rows, partial: true });
assert.equal(normalizeUnlistedSample({ tools: rows, sampled: 2, partial: false }), null);
assert.equal(normalizeUnlistedSample({ tools: rows, sampled: 3 }), null);
assert.match(renderToStaticMarkup(createElement(UnlistedToolsSection, { tools: [], status: "partial" })), /partial sample/);
assert.match(renderToStaticMarkup(createElement(UnlistedToolsSection, { tools: [], status: "unavailable" })), /unavailable/);

const originalFetch = globalThis.fetch;
const originalWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
Object.defineProperty(globalThis, "window", {
  configurable: true,
  value: {
    location: { origin: "http://127.0.0.1:4455", pathname: "/", search: "", hash: "" },
    sessionStorage: { getItem: (name: string) => name === "guard-token" ? "synthetic-session" : null },
  },
});
try {
  let seen = 0;
  for (const [status, body, expected] of [
    [200, { tools: rows, sampled: 3, partial: true }, "partial"],
    [200, { tools: rows }, "unavailable"],
    [503, { error: "browser_store_unavailable" }, "unavailable"],
    [404, {}, undefined],
  ] as const) {
    globalThis.fetch = async (input, init) => {
      if (String(input).endsWith("/v1/browser/drivers/unlisted")) {
        seen++;
        assert.equal(init?.method ?? "GET", "GET");
        assert.equal(new Headers(init?.headers).get("X-Guard-Dashboard-Session"), "synthetic-session");
        return Response.json(body, { status });
      }
      return Response.json({ sessions: [], grants: [], sites: [], drivers: [], connections: [], prompt_counts: [], asks: [] });
    };
    const page = await fetchBrowserArea();
    assert.equal(page.unlistedStatus, expected);
    assert.deepEqual(page.unlistedTools, expected === "partial" ? rows : []);
  }
  assert.equal(seen, 4);
  // Every required list has answered and one optional list hangs until the page gives up on it.
  const answerAll = globalThis.fetch;
  globalThis.fetch = (input, init) => (String(input).endsWith("/v1/browser/routes")
    ? new Promise((_resolve, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal?.reason)))
    : Promise.resolve(Response.json({ sessions: [], grants: [], sites: [], drivers: [], connections: [], prompt_counts: [], asks: [], tools: [], sampled: 0, partial: false })));
  const request = new AbortController();
  const cancelled = fetchBrowserArea(request.signal);
  setTimeout(() => request.abort(), 20);
  await assert.rejects(cancelled, { name: "AbortError" }, "a cancelled read is not shown as a page with a list missing");
  globalThis.fetch = answerAll;
  for (const path of ["/v1/browser/drivers/unlisted/extra", "/v1/browser/drivers/unlisted?x=1"]) {
    await assert.rejects(fetchBrowserProtectionApi(path), /Invalid browser protection API path/);
  }
  await assert.rejects(fetchBrowserProtectionApi("/v1/browser/drivers/unlisted", { method: "POST" }), /Invalid browser protection API path/);
  assert.equal(seen, 4);
  // Every route the history and "forget this device" controls call must pass the page's own allowlist.
  globalThis.fetch = async () => Response.json({});
  for (const path of ["history", "history/forget", "forget-device", "forget-device/preview"]) {
    assert.equal((await fetchBrowserProtectionApi(`/v1/browser/${path}`, { method: "POST", body: "{}" })).status, 200, path);
  }
} finally {
  globalThis.fetch = originalFetch;
  if (originalWindow) Object.defineProperty(globalThis, "window", originalWindow);
  else Reflect.deleteProperty(globalThis, "window");
}
