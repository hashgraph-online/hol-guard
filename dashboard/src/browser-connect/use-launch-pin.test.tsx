import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { createHash } from "node:crypto";

import { normalizeApprovalRequest } from "../guard-api";
import type { GuardApprovalRequest } from "../guard-types";
import { ReviewDecisionControls } from "../review-decision-controls";
import { BrowserConnectError, normalizeFloats } from "./browser-connect-api";
import { launchCanBePinned, launchFloat, launchPinCopy, notRecorded, pinLaunch } from "./use-launch-pin";

const FROM = "@playwright/mcp@latest";
const COMMAND = `npx -y ${FROM}`;
const digest = (text: string) => createHash("sha256").update(text).digest("hex");
const OFFER = { entry: "web", from: FROM, version: "0.0.86", entry_sha256: "synthetic-entry", launch_sha256: digest(COMMAND) };
const row = { driver: "browser.playwright-mcp", driver_label: "Playwright MCP", harness: "claude-code", harness_label: "Claude Code" };
const floats = normalizeFloats({ connections: [{ ...row, pin_offer: OFFER }] });
const float = floats[0]!;

function held(targets: string[], extra: Record<string, unknown> = {}): GuardApprovalRequest {
  return {
    request_id: "launch-1",
    harness: "claude-code",
    artifact_type: "package_request",
    artifact_id: "claude-code:project:package-request:synthetic",
    package_start: { targets, command: COMMAND },
    allowed_scopes: ["artifact"],
    ...extra,
  } as unknown as GuardApprovalRequest;
}

// Only the start of that same entry's package word, in the same AI tool, can be pinned.
assert.equal(await launchFloat(held([FROM]), floats), float);
for (const targets of [[], ["@playwright/mcp"], ["@playwright/mcp@0.0.86"], ["left-pad@latest"], [FROM, "left-pad"]]) {
  assert.equal(await launchFloat(held(targets), floats), null, targets.join());
}
assert.equal(await launchFloat(held([FROM], { harness: "codex" }), floats), null);
assert.equal(await launchFloat(held([FROM], { artifact_type: "tool_action_request" }), floats), null);
assert.equal(launchCanBePinned(held([FROM], { scope_restrictions: ["retry_cannot_reuse_approval"] })), false);
assert.equal(await launchFloat(held([FROM]), []), null);
// Another command with the same package word is not this entry's start, and a start two entries share names neither.
assert.equal(await launchFloat(held([FROM], { package_start: { targets: [FROM], command: `${COMMAND} --port 9000` } }), floats), null);
assert.equal(await launchFloat(held([FROM]), [{ ...float, launchSha256: null }]), null);
assert.equal(await launchFloat(held([FROM]), [float, { ...float, entry: "other" }]), null);

// The stored review keeps the start it holds; a command an agent tool ran is not a driver start.
{
  const stored = (extra: Record<string, unknown>) => normalizeApprovalRequest({
    ...held([FROM]),
    package_start: undefined,
    policy_action: "require-reapproval",
    action_envelope_json: {
      invoking_harness: "claude-code", package_manager: "npx", package_targets: [FROM],
      policy_action: "require-reapproval", policy_version: "synthetic", redacted_command: COMMAND, ...extra,
    },
  } as unknown as Parameters<typeof normalizeApprovalRequest>[0]);
  assert.deepEqual(stored({}).package_start, { targets: [FROM], command: COMMAND });
  assert.equal(await launchFloat(stored({}), floats), float);
  assert.equal(await launchFloat(stored({ tool_name: "Bash" }), floats), null);
}

// The card says what this start runs, and says so when only the pin went through.
assert.match(launchPinCopy(float).body, /later starts\. This start still runs the newest version once/);
assert.match(launchPinCopy(float, true).body, /already pinned to version 0\.0\.86\. This start still needs your answer/);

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
    const answerWith = (pinnedEntry: unknown, extra: Record<string, unknown> = {}, recorded = true) => {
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
          pinned_entry: pinnedEntry, ...extra,
        } : { connected: true, driver_recorded: recorded }), { status: 200 });
      };
    };
    const change = { name: "web", from: FROM, to: "@playwright/mcp@0.0.86", entry_sha256: "synthetic-entry" };
    answerWith(change);
    assert.deepEqual(await pinLaunch(float), { recorded: true });
    assert.deepEqual(calls.map((call) => call.path.replace(/.*\/drivers\//, "")), ["connect/preview", "connect"]);
    assert.deepEqual(calls[1]!.body, {
      driver: row.driver, harness: row.harness, before_sha256: "synthetic-digest", proof: "synthetic-challenge", version: "0.0.86",
    });
    for (const changed of [null, { ...change, name: "other" }, { ...change, from: "@playwright/mcp" }, { ...change, entry_sha256: "edited" }]) {
      answerWith(changed);
      await assert.rejects(pinLaunch(float), (error: unknown) => error instanceof BrowserConnectError && error.code === "settings_changed");
      assert.equal(calls.length, 1);
    }
    // Guard pinned the entry but could not record the version: the caller hears it, and the card says so.
    answerWith(change, {}, false);
    assert.deepEqual(await pinLaunch(float), { recorded: false });
    assert.match(notRecorded(float).message, /pinned your web entry .* could not record that version yet/);
    // The answer to a confirmation was lost: the entry is pinned, so nothing is written again.
    const pinned = { action: "already_connected", connected_as: ["web"], floating_entries: [] };
    answerWith(null, pinned);
    assert.deepEqual(await pinLaunch(float, { tried: true }), { recorded: true });
    assert.equal(calls.length, 1);
    // Only the version's record is missing, so the card still says that later starts ask.
    answerWith(null, { ...pinned, records_only: true });
    assert.deepEqual(await pinLaunch(float, { tried: true }), { recorded: false });
    // The entry starts some other version that Guard has not recorded, so this pin is not the one in place.
    answerWith(null, { ...pinned, unrecorded_version: "0.0.86" });
    await assert.rejects(pinLaunch(float, { tried: true }), /could not confirm that the web entry is pinned/);
    // A second entry may be the one at that version, so nothing is taken as pinned.
    answerWith(null, { ...pinned, connected_as: ["other", "web"] });
    await assert.rejects(pinLaunch(float, { tried: true }), /could not confirm that the web entry is pinned/);
    answerWith(null, pinned);
    await assert.rejects(pinLaunch(float), /entry changed/);
    answerWith(null, { ...pinned, floating_entries: ["web"] });
    await assert.rejects(pinLaunch(float, { tried: true }), /could not confirm/);
  } finally {
    globalThis.fetch = previousFetch;
    delete (globalThis as { window?: unknown }).window;
  }
}

console.log("launch pin tests passed");
