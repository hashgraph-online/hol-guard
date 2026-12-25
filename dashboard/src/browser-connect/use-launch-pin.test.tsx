import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import type { GuardApprovalRequest } from "../guard-types";
import { ReviewDecisionControls } from "../review-decision-controls";
import { BrowserConnectError, normalizeFloats } from "./browser-connect-api";
import { launchCanBePinned, launchFloat, launchPinCopy, pinLaunch } from "./use-launch-pin";

const FROM = "@playwright/mcp@latest";
const row = { driver: "browser.playwright-mcp", driver_label: "Playwright MCP", harness: "claude-code", harness_label: "Claude Code" };
const floats = normalizeFloats({ connections: [{ ...row, pin_offer: { entry: "web", from: FROM, version: "0.0.86" } }] });
const float = floats[0]!;

function held(targets: string[], extra: Record<string, unknown> = {}): GuardApprovalRequest {
  return {
    request_id: "launch-1",
    harness: "claude-code",
    artifact_type: "package_request",
    artifact_id: "claude-code:project:package-request:synthetic",
    action_envelope_json: { package_targets: targets },
    allowed_scopes: ["artifact"],
    ...extra,
  } as unknown as GuardApprovalRequest;
}

// Only the start of that same entry's package word, in the same AI tool, can be pinned.
assert.equal(launchFloat(held([FROM]), floats), float);
for (const targets of [[], ["@playwright/mcp"], ["@playwright/mcp@0.0.86"], ["left-pad@latest"], [FROM, "left-pad"]]) {
  assert.equal(launchFloat(held(targets), floats), null, targets.join());
}
assert.equal(launchFloat(held([FROM], { harness: "codex" }), floats), null);
assert.equal(launchFloat(held([FROM], { artifact_type: "tool_action_request" }), floats), null);
assert.equal(launchCanBePinned(held([FROM], { scope_restrictions: ["retry_cannot_reuse_approval"] })), false);
assert.equal(launchFloat(held([FROM]), []), null);

// The card offers the pin first, then once, then the entry as it is, and keeps the wider choices.
function card(eligible: boolean, checked: boolean): string {
  return renderToStaticMarkup(createElement(ReviewDecisionControls, {
    simpleMcp: false,
    pin: { ...launchPinCopy(float), checked, onChange: () => undefined },
    commonScopeOptions: [], broaderScopeOptions: [], advancedScopeOptions: [], blockScopeOptions: [],
    hasAllowScope: true, taskCapabilityCopy: null, exactActionPersistenceEligible: eligible, rememberExactAction: false,
    allowScope: "artifact", blockScope: "artifact",
    onAllowScopeChange: () => undefined, onBlockScopeChange: () => undefined, onRememberExactActionChange: () => undefined,
  }));
}
{
  const page = card(true, true);
  const order = ["Pin and allow", "Allow once", "Always allow this entry as it is", "More choices"].map((text) => page.indexOf(text));
  assert.ok(order.every((at, index) => at > (order[index - 1] ?? -1)), order.join());
  assert.match(page, /runs whatever version is newest/);
  assert.equal(page.split('aria-checked="true"').length - 1, 1);
  assert.doesNotMatch(card(false, false), /Always allow this entry as it is/);
}

// Pinning previews, then confirms that exact change; a changed entry writes nothing.
{
  const storage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  Object.defineProperty(globalThis, "window", { configurable: true, value: {
    location: { origin: "http://localhost:4174", pathname: "/", search: "", hash: "" },
    sessionStorage: storage, localStorage: storage,
  } });
  const previousFetch = globalThis.fetch;
  try {
    let calls: Array<{ path: string; body: Record<string, unknown> }> = [];
    const answerWith = (pinnedEntry: unknown) => {
      calls = [];
      globalThis.fetch = async (input, init) => {
        const path = new URL(String(input), "http://localhost:4174").pathname;
        calls.push({ path, body: JSON.parse(String(init?.body)) as Record<string, unknown> });
        return new Response(JSON.stringify(path.endsWith("/preview") ? {
          driver: { id: row.driver, label: row.driver_label },
          harness: { id: row.harness, label: row.harness_label },
          settings_path: "~/.claude.json", server_name: "web", entry: { package: "@playwright/mcp@0.0.86" },
          pin: { version: "0.0.86", shipped: true, warnings: [] },
          action: "repin", challenge: "synthetic-challenge", before_sha256: "synthetic-digest",
          pinned_entry: pinnedEntry,
        } : { connected: true, driver_recorded: true }), { status: 200 });
      };
    };
    answerWith({ name: "web", from: FROM, to: "@playwright/mcp@0.0.86" });
    await pinLaunch(float);
    assert.deepEqual(calls.map((call) => call.path.replace(/.*\/drivers\//, "")), ["connect/preview", "connect"]);
    assert.deepEqual(calls[1]!.body, {
      driver: row.driver, harness: row.harness, before_sha256: "synthetic-digest", proof: "synthetic-challenge", version: "0.0.86",
    });
    for (const changed of [null, { name: "other", from: FROM, to: "@playwright/mcp@0.0.86" }, { name: "web", from: "@playwright/mcp", to: "@playwright/mcp@0.0.86" }]) {
      answerWith(changed);
      await assert.rejects(pinLaunch(float), (error: unknown) => error instanceof BrowserConnectError && error.code === "settings_changed");
      assert.equal(calls.length, 1);
    }
  } finally {
    globalThis.fetch = previousFetch;
    delete (globalThis as { window?: unknown }).window;
  }
}

console.log("launch pin tests passed");
