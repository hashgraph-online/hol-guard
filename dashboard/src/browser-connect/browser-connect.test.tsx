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
  entry: { command: "npx", args: ["-y", "@playwright/mcp@latest", "--isolated"] },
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
const render = (overrides: Partial<typeof preview>, error: string | null = null) =>
  renderToStaticMarkup(
    createElement(ReadyBody, {
      preview: { ...preview, ...overrides },
      busy: false,
      error,
      onConfirm: noop,
      onReload: noop,
      onNavigate: () => {},
    }),
  );

// A writable preview shows the file, the entry, the isolated profile, the restart and one confirm button.
const ready = render({});
assert.match(ready, /~\/\.codex\/config\.toml/);
assert.match(ready, /@playwright\/mcp@latest/);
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
assert.match(connectFailureMessage(new BrowserConnectError("browser_proof_invalid", 403)), /expired or was already used/);
assert.match(connectFailureMessage(new BrowserConnectError("unauthorized", 401)), /Ask the agent for a new one/);

// Already connected and conflicting settings write nothing and offer no confirm button.
const connected = render({ action: "already_connected", connectedAs: ["web"], challenge: null });
assert.match(connected, /Already connected as web/);
assert.doesNotMatch(connected, /<button/);
const conflict = render({ action: "conflict", problem: "The file has a different entry named playwright.", challenge: null });
assert.match(conflict, /different entry named playwright/);
assert.doesNotMatch(conflict, /Connect Playwright MCP/);

// The page opens on the AI tool the link names and offers the other two.
const page = renderToStaticMarkup(
  createElement(BrowserConnectPage, { target: { driver: "browser.playwright-mcp", harness: "cursor" }, onNavigate: () => {} }),
);
assert.match(page, /aria-current="page"[^>]*>Cursor</);
assert.match(page, />Claude Code</);
assert.match(page, />Codex</);

// A preview without a challenge never posts.
await assert.rejects(confirmBrowserConnect({ ...preview, challenge: null }), (error: unknown) => error instanceof BrowserConnectError && error.code === "browser_nothing_to_change");

// The fetch allowlist takes the connect routes and still refuses neighbours.
for (const path of ["/v1/browser/drivers/connect/apply", "/v1/browser/drivers/connections/x", "/v1/browser/drivers/connect?x=1"]) {
  await assert.rejects(fetchBrowserProtectionApi(path), /Invalid browser protection API path/, path);
}

console.log("browser-connect tests passed");
