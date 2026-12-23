import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { normalizeUnlistedTools, unlistedToolsReport } from "./browser-area-unlisted";
import { UnlistedToolsSection } from "./browser-area-unlisted-section";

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
  "Browser tools HOL Guard does not know yet\n\n- browser.playwright-mcp: browser_zap (asked 2 times)\n- browser.chrome-devtools-mcp: new_idea (asked 1 time)",
);

const markup = renderToStaticMarkup(createElement(UnlistedToolsSection, { tools: rows }));
assert.match(markup, /Copy the anonymized report to clipboard/);
assert.match(markup, /Playwright MCP, asked 2 times/);
assert.doesNotMatch(markup, /private\.example/);
assert.equal(renderToStaticMarkup(createElement(UnlistedToolsSection, { tools: [] })), "");
