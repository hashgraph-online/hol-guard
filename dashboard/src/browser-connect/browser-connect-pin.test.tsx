import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { DriverPinCards } from "../browser-area/browser-area-pins";
import { normalizeFloats, normalizePreview } from "./browser-connect-api";
import { ReadyBody } from "./browser-connect-page";

const answer = {
  driver: { id: "browser.playwright-mcp", label: "Playwright MCP" },
  harness: { id: "claude-code", label: "Claude Code" },
  settings_path: "~/.claude.json",
  server_name: "web",
  entry: { package: "@playwright/mcp@0.0.86" },
  action: "repin",
  isolated_profile: false,
  pin: { version: "0.0.86", shipped: true, warnings: [] },
  challenge: "synthetic-challenge",
};

function render(payload: Record<string, unknown>): string {
  return renderToStaticMarkup(createElement(ReadyBody, {
    preview: normalizePreview({ ...answer, ...payload }),
    busy: false,
    error: null,
    confirmFailed: false,
    onConfirm: async () => undefined,
    onReload: async () => undefined,
    onCancel: () => undefined,
  }));
}

// A floating entry Guard can pin gets one link to the exact version, not an edit to make by hand.
{
  const page = render({
    action: "already_connected",
    connected_as: ["web"],
    floating_entries: ["web"],
    pin_note: "Run the command by hand.",
    pin_offer: { entry: "web", from: "@playwright/mcp@latest", version: "0.0.86", entry_sha256: "synthetic-entry" },
    challenge: null,
  });
  assert.match(page, /Pin this driver/);
  assert.match(page, /browser\/connect\/browser\.playwright-mcp\/claude-code\/0\.0\.86/);
  assert.doesNotMatch(page, /by hand/);
}

// Without an offer the note stays and nothing is offered.
for (const pin_offer of [null, undefined, {}, { entry: "web" }, "web"]) {
  const page = render({
    action: "already_connected",
    connected_as: ["web"],
    floating_entries: ["web"],
    pin_note: "Change the package by hand.",
    pin_offer,
    challenge: null,
  });
  assert.doesNotMatch(page, /Pin this driver/);
  assert.match(page, /by hand/);
}

// The confirmation names the one change in the person's own entry, and claims nothing about its profile.
{
  const page = render({ pinned_entry: { name: "web", from: "@playwright/mcp@latest", to: "@playwright/mcp@0.0.86", entry_sha256: "synthetic-entry" } });
  assert.match(page, /changes only the package version in your web entry/);
  assert.match(page, /- @playwright\/mcp@latest\n\+ @playwright\/mcp@0\.0\.86/);
  assert.match(page, /Pin version 0\.0\.86/);
  assert.doesNotMatch(page, /Browser profile/);
}
// Guard's own entry keeps the full preview.
assert.match(render({}), /Entry after the change/);
assert.match(render({}), /Browser profile/);

// The Browser area shows one card per entry Guard can pin.
{
  const row = { driver: "browser.playwright-mcp", driver_label: "Playwright MCP", harness: "claude-code", harness_label: "Claude Code" };
  const floats = normalizeFloats({
    connections: [
      { ...row, pin_offer: { entry: "web", from: "@playwright/mcp@latest", version: "0.0.86", entry_sha256: "synthetic-entry" } },
      { ...row, harness: "codex", harness_label: "Codex", pin_offer: null },
      { ...row, harness: "cursor" },
      7,
    ],
  });
  assert.equal(floats.length, 1);
  const cards = renderToStaticMarkup(createElement(DriverPinCards, { floats }));
  assert.match(cards, /Claude Code starts Playwright MCP without an exact version/);
  assert.match(cards, /Pin this driver/);
  assert.match(cards, /browser\.playwright-mcp\/claude-code\/0\.0\.86/);
  assert.equal(renderToStaticMarkup(createElement(DriverPinCards, { floats: [] })), "");
  assert.deepEqual(normalizeFloats({ connections: "none" }), []);
}

console.log("browser-connect pin tests passed");
