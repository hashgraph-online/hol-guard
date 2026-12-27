import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { BrowserProtectionApiError } from "./browser-area-api";
import { MAX_LIVE_ACTIONS, normalizeLiveSessions } from "./browser-area-live-api";
import {
  browserKindLabel,
  doneText,
  isKeeping,
  keepFailed,
  LiveStripSection,
  type LiveStripState,
} from "./browser-area-live-strip";

const SHOP = "https://shop.example.test";
const DOCS = "https://docs.example.test";

const sessions = normalizeLiveSessions({
  sessions: [
    {
      session: "one",
      harness: "claude-code",
      browser: "isolated",
      state: "running",
      cause: null,
      site: null,
      read_sites: [DOCS, SHOP],
      act_sites: [SHOP],
      actions: Array.from({ length: 25 }, (_, index) => ({ verb: "open", site: DOCS, at: 1_795_000_000 - index, typed: "typed text", title: "page title" })),
      asks: [{ verb: "pay", site: SHOP, at: "2026-12-20T10:00:00Z" }],
    },
    { session: "two", harness: "codex", browser: "shared", state: "paused", cause: "ask-cap", site: SHOP, actions: [], asks: [] },
    { session: "three", harness: "gemini", browser: "provider", provider: "Browserbase", state: "paused", cause: "user", site: null },
    { session: "four", harness: "cursor", browser: "later-kind", state: "stopped" },
    { session: "five", harness: "codex", state: "later-state" },
    { harness: "codex", state: "running" },
  ],
});

// Rows Guard would not send are dropped; the rest keep only the named fields and 20 steps.
assert.deepEqual(sessions.map((live) => live.session), ["one", "two", "three", "four"]);
assert.equal(sessions[0].actions.length, MAX_LIVE_ACTIONS);
assert.deepEqual(Object.keys(sessions[0].actions[0]).sort(), ["atMs", "site", "verb"]);
assert.equal(sessions[0].actions[0].atMs, 1_795_000_000_000);
assert.equal(sessions[0].asks[0].atMs, Date.parse("2026-12-20T10:00:00Z"));
assert.throws(
  () => normalizeLiveSessions({}),
  (error: unknown) => error instanceof BrowserProtectionApiError && error.code === "browser_answer_invalid",
);

assert.equal(browserKindLabel("isolated"), "Throwaway browser");
assert.equal(browserKindLabel("shared"), "Your own browser");
assert.equal(browserKindLabel("provider"), "Browser at a provider");
assert.equal(browserKindLabel("later-kind"), "Browser not known");

function strip(state: Partial<LiveStripState>, busy = false): string {
  const full: LiveStripState = { sessions: [], loadError: null, busy: false, message: null, control: () => undefined, ...state };
  return renderToStaticMarkup(createElement(LiveStripSection, { state: full, busy, onChange: () => undefined }));
}

// A person's turn is shown with its step and site, announced, and can be given back. Unknown reasons still show.
const turns = normalizeLiveSessions({
  sessions: [
    { session: "six", harness: "codex", state: "running", turn: { id: "t1", reason: "second-factor", site: "shop.example.test", expires_unix: 1, code: "123456" } },
    { session: "seven", harness: "cursor", state: "running", turn: { id: "t2", reason: "later-reason", site: null } },
    { session: "eight", harness: "cursor", state: "running", turn: { reason: "captcha", site: null } },
  ],
});
assert.deepEqual(turns.map((live) => live.turn), [{ id: "t1", reason: "second-factor", site: "shop.example.test" }, { id: "t2", reason: null, site: null }, null]);
assert.equal(sessions[0].turn, null);
const turn = strip({ sessions: [turns[0]] });
assert.match(turn, /Enter the sign-in code[\s\S]*shop\.example\.test[\s\S]*codex sees nothing until you are done\./);
assert.match(turn, /It is your turn in the browser of codex\./);
assert.match(turn, /Give the browser back/);
assert.match(strip({ sessions: [turns[1]] }), /Do the step that needs you\. cursor sees nothing/);
assert.doesNotMatch(strip({ sessions: [sessions[0]] }), /Give the browser back/);

assert.match(strip({ sessions: [sessions[2]] }), /This browser runs at Browserbase, not on this computer\./);

// A running session shows its browser, both lists, its steps and asks, and can be paused or stopped.
const running = strip({ sessions: [sessions[0]] });
assert.match(running, /Throwaway browser/);
assert.match(running, /Sites opened[\s\S]*docs\.example\.test[\s\S]*Can act on[\s\S]*shop\.example\.test/);
assert.match(running, /Last 20 steps/);
assert.match(running, /Waiting for your answer[\s\S]*Payment step/);
assert.match(running, /aria-label="Pause claude-code"/);
assert.match(running, /aria-label="Stop claude-code"/);
assert.doesNotMatch(running, /typed text|page title|Stop all|is paused/);

// The pause card names the site behind the asks and offers the three answers.
const capped = strip({ sessions: [sessions[1]] });
assert.match(capped, /codex asked for too many browser approvals/);
for (const label of ["Continue", "Stop the session", "Block the site"]) assert.match(capped, new RegExp(label));
assert.match(capped, /role="status"[^>]*>codex is paused in the browser\./);
assert.doesNotMatch(capped, /aria-label="Pause codex"/);

// A session the person paused has no site to block.
const paused = strip({ sessions: [sessions[2]] });
assert.match(paused, /You paused gemini/);
assert.doesNotMatch(paused, /Block the site/);

// A stopped session has no way back.
const stopped = strip({ sessions: [sessions[3]] });
assert.match(stopped, /cannot use the browser again/);
assert.doesNotMatch(stopped, /<button/);

// Stop all needs two sessions that can still be stopped, and every button waits for a change in flight.
assert.match(strip({ sessions }), /Stop all/);
assert.doesNotMatch(strip({ sessions: [sessions[0], sessions[3]] }), /Stop all/);
const busy = strip({ sessions }, true);
assert.equal((busy.match(/<button/g) ?? []).length, (busy.match(/disabled=""/g) ?? []).length);

// Nothing shows before the first answer. A failed read says so and keeps the rows it had, with Stop.
assert.equal(strip({ sessions: null }), "");
assert.match(strip({ sessions: null, loadError: "browser_request_failed" }), /could not refresh live activity/);
assert.match(strip({}), /No agent used a browser in the last hour/);
const failed = strip({ sessions: [sessions[0]], loadError: "browser_store_unavailable" });
assert.match(failed, /could not refresh live activity/);
assert.match(failed, /aria-label="Stop claude-code"/);


// After a sign-in Guard asks whether agents stay signed in there. A row without a known state shows nothing.
const offers = normalizeLiveSessions({
  sessions: ["offered", "keeping", "failed", "later-state"].map((state) => ({
    session: state,
    harness: "codex",
    state: "running",
    offer: { id: `offer-${state}`, site: "example-shop.com", state, cookies: "planted-value" },
  })),
});
assert.deepEqual(offers[0].offer, { id: "offer-offered", site: "example-shop.com", state: "offered" });
// Without its name an offer could not be answered, so it is not shown.
assert.equal(
  normalizeLiveSessions({
    sessions: [{ session: "one", harness: "codex", state: "running", offer: { site: "example-shop.com", state: "offered" } }],
  })[0].offer,
  null,
);
assert.equal(offers[3].offer, null);
const offer = strip({ sessions: [offers[0]] });
assert.match(offer, /Stay signed in here/);
assert.match(offer, /Not now/);
assert.match(offer, /Stay signed in on example-shop\.com\?/);
assert.match(strip({ sessions: [offers[1]] }), /Keeping the sign-in/);
assert.match(strip({ sessions: [offers[2]] }), /could not keep the sign-in/);
// An answer to the offer never reads as a stopped session, and the list waits until Guard is done.
assert.match(doneText({ action: "keep", session: "one", offer: "a" }, 0), /keeps the sign-in/);
assert.match(doneText({ action: "no-keep", session: "one", offer: "a" }, 0), /does not keep the sign-in/);
assert.match(doneText({ action: "stop", session: "one" }, 0), /session is stopped/);
assert.deepEqual(offers.map((live) => isKeeping([live])), [false, true, false, false]);
assert.deepEqual(offers.map((live) => keepFailed([live])), [false, false, true, false]);

console.log("browser-area-live-strip tests passed");
