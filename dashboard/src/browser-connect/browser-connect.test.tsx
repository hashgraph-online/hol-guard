import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { fetchBrowserProtectionApi } from "../guard-api";
import {
  browserConnectPath,
  BrowserConnectError,
  confirmBrowserConnect,
  fetchBrowserDriverRestarts,
  normalizePreview,
  normalizeRestarts,
  normalizeUpdates,
  parseBrowserConnectPath,
} from "./browser-connect-api";
import { DriverUpdateCards, offeredUpdates } from "../browser-area/browser-area-updates";
import { DriverRestartCards, watchDriverRestarts } from "../browser-area/browser-area-restarts";
import { BrowserConnectPage, ConnectedBody, connectFailureMessage, ReadyBody, WroteList } from "./browser-connect-page";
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

// A third segment pins an exact stable version, and only that.
assert.deepEqual(parseBrowserConnectPath("/extensions/browser/connect/playwright/codex/1.2.3"), {
  driver: "playwright",
  harness: "codex",
  version: "1.2.3",
});
for (const version of ["latest", "1.2", "1.2.3-beta.1", "01.2.3", "1.2.3.4", ""]) {
  assert.equal(parseBrowserConnectPath(`/extensions/browser/connect/playwright/codex/${version}`), null, version);
}
assert.equal(
  browserConnectPath({ driver: "playwright", harness: "codex", version: "1.2.3" }),
  "/extensions/browser/connect/playwright/codex/1.2.3",
);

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
// An entry at a version Guard never recorded says how to record it.
const unrecorded = render(normalizePreview({
  ...answer,
  action: "already_connected",
  connected_as: ["web"],
  unrecorded_version: "0.0.99",
  unrecorded_note: "To record that version, run `hol-guard browser connect playwright --harness codex --pin 0.0.99`.",
  challenge: null,
}));
assert.match(unrecorded, /has not recorded version 0\.0\.99/);
assert.match(unrecorded, /--pin 0\.0\.99/);
assert.doesNotMatch(unrecorded, /Nothing needs to change/);
// A floating entry beside it does not hide how to record the unrecorded version.
const floatingBesideUnrecorded = render(normalizePreview({
  ...answer,
  action: "already_connected",
  connected_as: ["pw", "old", "other"],
  floating_entries: ["other"],
  pin_note: "Pin it.",
  unrecorded_version: "0.0.40",
  unrecorded_note: "To record that version, run `hol-guard browser connect playwright --harness codex --pin 0.0.40`.",
  challenge: null,
}));
assert.match(floatingBesideUnrecorded, /not on the version Guard connects/);
assert.match(floatingBesideUnrecorded, /Pin it\./);
assert.match(floatingBesideUnrecorded, /--pin 0\.0\.40/);
// A re-pin names the other entries it leaves floating.
const repinBeside = render(normalizePreview({ ...answer, action: "repin", floating_entries: ["other"], pin_note: "Pin it." }));
assert.match(repinBeside, /leaves your other entries for this driver as they are/);
assert.match(repinBeside, /other: Pin it\./);
// An entry pinned by hand that Guard has not recorded offers one confirmation that only records it.
const recordPreview = normalizePreview({ ...answer, action: "already_connected", connected_as: ["web"], records_only: true });
assert.equal(recordPreview.recordsOnly, true);
assert.equal(preview.recordsOnly, false);
const record = render(recordPreview);
assert.match(record, /has not recorded this version yet/);
assert.match(record, /Record this version/);
assert.doesNotMatch(record, /Already connected/);
assert.doesNotMatch(record, /leaves your other entries/);
// Entries beside the one being recorded are named before and after the confirmation.
const recordBeside = normalizePreview({
  ...answer,
  action: "already_connected",
  connected_as: ["web", "other"],
  records_only: true,
  floating_entries: ["other"],
  pin_note: "Pin it.",
  unrecorded_version: "0.0.40",
  unrecorded_note: "An entry starts Playwright MCP 0.0.40, which Guard has not recorded.",
});
for (const html of [
  render(recordBeside),
  renderToStaticMarkup(createElement(ConnectedBody, { preview: recordBeside, driverRecorded: true, wrote: [] })),
]) {
  assert.match(html, /leaves your other entries for this driver as they are/);
  assert.match(html, /other: Pin it\./);
  assert.match(html, /Playwright MCP 0\.0\.40, which Guard has not recorded/);
}
assert.match(render(recordBeside), /Record this version/);
const doneAlone = renderToStaticMarkup(createElement(ConnectedBody, { preview: recordPreview, driverRecorded: true, wrote: [] }));
assert.match(doneAlone, /is connected to/);
assert.doesNotMatch(doneAlone, /leaves your other entries/);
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
      assert.deepEqual(await confirmBrowserConnect(preview), { driverRecorded: recorded, wrote: [] });
    }
    // The answer lists what the connect wrote and where.
    const wroteLines = ["Added the web server in a settings file: npx -y @playwright/mcp@0.0.86 --isolated"];
    globalThis.fetch = async () => new Response(
      JSON.stringify({ connected: true, driver_recorded: true, wrote: { lines: wroteLines, changes: [] } }),
      { status: 200 },
    );
    assert.deepEqual(await confirmBrowserConnect(preview), { driverRecorded: true, wrote: wroteLines });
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

// A version chosen by hand shows its card and its warnings before Connect,
// and a re-pin says it changes the version rather than adding an entry.
{
  const pinned = normalizePreview({
    ...answer,
    action: "repin",
    pin: {
      version: "99.0.0",
      shipped: false,
      published_at: "2026-02-01T00:00:00+00:00",
      same_publisher: false,
      warnings: ["A different account published 99.0.0 than the version Guard ships."],
    },
  });
  assert.equal(pinned.action, "repin");
  assert.deepEqual(pinned.pin, {
    version: "99.0.0",
    shipped: false,
    publishedAt: "2026-02-01T00:00:00+00:00",
    samePublisher: false,
    warnings: ["A different account published 99.0.0 than the version Guard ships."],
  });
  const html = render(pinned, null, false);
  assert.match(html, /changes the version its Playwright MCP entry starts/);
  assert.match(html, /chosen by hand/);
  assert.match(html, /Published 2026-02-01/);
  assert.match(html, /Check this version before you connect it/);
  assert.match(html, /A different account published 99\.0\.0/);
  assert.match(html, /Pin version 99\.0\.0/);
  assert.equal(normalizePreview(answer).pin, null);
  // Recording a hand-pinned version grants the same approval, so it shows the same facts first.
  const recordOnly = render(normalizePreview({ ...answer, action: "already_connected", connected_as: ["web"], records_only: true, pin: pinned.pin && {
    version: "99.0.0", shipped: false, published_at: "2026-02-01T00:00:00+00:00", same_publisher: false,
    warnings: ["A different account published 99.0.0 than the version Guard ships."],
  } }), null, false);
  assert.match(recordOnly, /Record this version/);
  assert.match(recordOnly, /chosen by hand/);
  assert.match(recordOnly, /Check this version before you connect it/);
  assert.match(recordOnly, /A different account published 99\.0\.0/);
}

// The update check offers only a version past the cool-down, for the AI tools
// that already start the driver, and each button opens a version-bound page.
{
  const updates = normalizeUpdates({
    updates: [
      { driver: "browser.playwright-mcp", label: "Playwright MCP", pinned_version: "0.0.86", harnesses: ["codex", "cursor"],
        update: { state: "available", version: "0.0.90", same_publisher: true } },
      { driver: "browser.chrome-devtools-mcp", label: "Chrome DevTools MCP", pinned_version: "1.0.0", harnesses: ["codex"],
        update: { state: "waiting", version: "1.1.0", offered_after: "2026-03-08T00:00:00+00:00" } },
    ],
  });
  assert.equal(updates.length, 2);
  assert.deepEqual(offeredUpdates(updates).map((row) => row.driver), ["browser.playwright-mcp"]);
  const html = renderToStaticMarkup(createElement(DriverUpdateCards, { updates }));
  assert.match(html, /Update available: Playwright MCP 0\.0\.86 to 0\.0\.90, same publisher/);
  assert.match(html, /href="\/extensions\/browser\/connect\/browser\.playwright-mcp\/codex\/0\.0\.90"/);
  assert.match(html, /Update in Cursor/);
  assert.doesNotMatch(html, /Chrome DevTools/);
  const changed = [{ ...updates[0], state: "publisher_changed" as const }];
  const changedHtml = renderToStaticMarkup(createElement(DriverUpdateCards, { updates: changed }));
  assert.match(changedHtml, /from a different publisher/);
  assert.doesNotMatch(changedHtml, /<a /, "a publisher change offers no update link");
  assert.match(changedHtml, /--pin 0\.0\.90/, "it says how to pin by hand");
  const unknown = [{ ...updates[0], state: "publisher_unknown" as const }];
  const unknownHtml = renderToStaticMarkup(createElement(DriverUpdateCards, { updates: unknown }));
  assert.match(unknownHtml, /publisher unknown/);
  assert.doesNotMatch(unknownHtml, /different publisher|not the one that published/);
  assert.doesNotMatch(unknownHtml, /<a /, "an unknown publisher offers no update link");
  // An entry the person wrote is named, with the steps to change it by hand.
  const manual = normalizeUpdates({
    updates: [{ driver: "browser.playwright-mcp", label: "Playwright MCP", pinned_version: "0.0.86",
      harnesses: [], manual_harnesses: ["cursor"], update: { state: "available", version: "0.0.90" } }],
  });
  const manualHtml = renderToStaticMarkup(createElement(DriverUpdateCards, { updates: manual }));
  assert.match(manualHtml, /Guard does not change this entry/);
  assert.match(manualHtml, /--harness cursor --pin 0\.0\.90/);
  assert.doesNotMatch(manualHtml, /<a /);
  assert.equal(renderToStaticMarkup(createElement(DriverUpdateCards, { updates: [] })), "");
  assert.deepEqual(normalizeUpdates({ updates: "nope" }), []);
}

// A confirmation for a hand-pinned version names that version, so the
// session bound to it can match; the shipped version sends none.
{
  const storage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  const hadWindow = "window" in globalThis;
  const previousWindow = (globalThis as { window?: unknown }).window;
  Object.defineProperty(globalThis, "window", { configurable: true, value: {
    location: { origin: "http://localhost:4174", pathname: "/", search: "", hash: "" },
    sessionStorage: storage, localStorage: storage,
  } });
  const previousFetch = globalThis.fetch;
  const bodies: Record<string, unknown>[] = [];
  try {
    globalThis.fetch = async (_input, init) => {
      bodies.push(JSON.parse(String(init?.body)));
      return new Response(JSON.stringify({ connected: true, driver_recorded: true }), { status: 200 });
    };
    const pin = { version: "99.0.0", shipped: false, publishedAt: null, samePublisher: true, warnings: [] };
    await confirmBrowserConnect({ ...preview, pin }, "99.0.0");
    const shipped = { ...preview, pin: { ...pin, version: "0.0.86", shipped: true } };
    await confirmBrowserConnect(shipped, "0.0.86");
    await confirmBrowserConnect(shipped);
    assert.equal(bodies[0].version, "99.0.0");
    assert.equal(bodies[1].version, "0.0.86", "a link that names the shipped version keeps it, so the entry moves back");
    assert.equal("version" in bodies[2], false, "a link without a version sends none");
  } finally {
    globalThis.fetch = previousFetch;
    if (hadWindow) Object.defineProperty(globalThis, "window", { configurable: true, value: previousWindow });
    else delete (globalThis as { window?: unknown }).window;
  }
}

// BP-T023: a connected AI tool still running the server it had before connect gets a restart card.
{
  const restarts = normalizeRestarts({
    connections: [
      { driver: "browser.playwright-mcp", harness: "claude-code", harness_label: "Claude Code", connected: true,
        restart: { restart_required: true, message: "Restart Claude Code to finish connecting.", detail: "It is still running an older version." } },
      { driver: "browser.playwright-mcp", harness: "codex", harness_label: "Codex", connected: true, restart: null },
      { driver: "browser.chrome-devtools-mcp", harness: "cursor", connected: false },
      "not a row",
    ],
  });
  assert.deepEqual(restarts, [{
    driver: "browser.playwright-mcp",
    harness: "claude-code",
    harnessLabel: "Claude Code",
    message: "Restart Claude Code to finish connecting.",
    detail: "It is still running an older version.",
  }]);
  assert.deepEqual(normalizeRestarts(null), []);
  const card = renderToStaticMarkup(createElement(DriverRestartCards, { restarts }));
  assert.match(card, /Restart Claude Code to finish connecting\./);
  assert.match(card, /role="status"/);
  assert.equal(renderToStaticMarkup(createElement(DriverRestartCards, { restarts: [] })), "");
}

// An answer that cannot be read is an error, not an empty list that would clear the notice.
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
    const answers: Array<[string, number]> = [
      [JSON.stringify({ connections: [] }), 503],
      ["not json", 200],
      ["{}", 200],
      [JSON.stringify({ connections: "none" }), 200],
    ];
    for (const [body, status] of answers) {
      globalThis.fetch = async () => new Response(body, { status });
      await assert.rejects(
        fetchBrowserDriverRestarts(),
        (error: unknown) => !(error instanceof ReferenceError),
        `${status} ${body}`,
      );
    }
    globalThis.fetch = async () => new Response(JSON.stringify({ connections: [] }), { status: 200 });
    assert.deepEqual(await fetchBrowserDriverRestarts(), []);
  } finally {
    globalThis.fetch = previousFetch;
    if (hadWindow) Object.defineProperty(globalThis, "window", { configurable: true, value: previousWindow });
    else delete (globalThis as { window?: unknown }).window;
  }
}

// The notice goes away once the AI tool restarted, without reloading the page.
{
  const stale = [{ driver: "browser.playwright-mcp", harness: "claude-code", message: "Restart Claude Code.", detail: "Older version." }];
  const answers: Array<() => Promise<typeof stale>> = [
    async () => stale,
    async () => { throw new Error("not reachable"); },
    async () => [],
  ];
  const shown: number[] = [];
  const listeners: { focus?: () => void; tick?: () => void } = {};
  let hidden = false;
  let stopped = 0;
  const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
  const stop = watchDriverRestarts(
    () => (answers.shift() ?? (async () => []))(),
    (rows) => shown.push(rows.length),
    {
      onFocus: (listener) => { listeners.focus = listener; return () => { stopped += 1; }; },
      every: (listener) => { listeners.tick = listener; return () => { stopped += 1; }; },
      hidden: () => hidden,
    },
  );
  await settle();
  assert.deepEqual(shown, [1]);
  // A failed read keeps the notice; a page out of view does not ask.
  listeners.focus?.();
  await settle();
  hidden = true;
  listeners.tick?.();
  await settle();
  assert.deepEqual(shown, [1]);
  hidden = false;
  listeners.tick?.();
  await settle();
  assert.deepEqual(shown, [1, 0]);
  listeners.focus?.();
  stop();
  await settle();
  assert.deepEqual(shown, [1, 0]);
  assert.equal(stopped, 2);
}

// BP-T025: the connected page lists what Guard changed.
{
  const list = renderToStaticMarkup(createElement(WroteList, { lines: ["Created a settings file with the web server: npx -y web@1.0.0"] }));
  assert.match(list, /What Guard changed/);
  assert.match(list, /Created a settings file with the web server/);
  assert.equal(renderToStaticMarkup(createElement(WroteList, { lines: [] })), "");
}

console.log("browser-connect tests passed");
