import assert from "node:assert/strict";

import { readJsonInTime } from "./guard-api";
import { guardAwayNoticeNeeded, inboxShowsRecoveryCard } from "./guard-away-notice";
import { guardIsUnreachable } from "./home-runtime-error";

const inboxStates = [
  { name: "still loading", inbox: { requests: { kind: "loading" }, activeRequestId: null }, ownCard: false },
  { name: "failed", inbox: { requests: { kind: "error" }, activeRequestId: null }, ownCard: true },
  { name: "empty", inbox: { requests: { kind: "ready", items: [] }, activeRequestId: null }, ownCard: true },
  { name: "with reviews", inbox: { requests: { kind: "ready", items: [{}] }, activeRequestId: null }, ownCard: false },
  { name: "with one open review", inbox: { requests: { kind: "ready", items: [] }, activeRequestId: "r1" }, ownCard: false },
] as const;

for (const { name, inbox, ownCard } of inboxStates) {
  assert.equal(inboxShowsRecoveryCard(inbox), ownCard, `own card, inbox ${name}`);
  assert.equal(guardAwayNoticeNeeded("inbox", "error", inbox), !ownCard, `exactly one card, inbox ${name}`);
  assert.equal(guardAwayNoticeNeeded("inbox", "ready", inbox), false, `no notice while Guard answers, inbox ${name}`);
}

const empty = inboxStates[2].inbox;
assert.equal(guardAwayNoticeNeeded("settings", "error", empty), true);
assert.equal(guardAwayNoticeNeeded("home", "error", empty), false, "Home has its own card");

// Guard can accept a request and never answer it. The dashboard has to notice that as well.
const realFetch = globalThis.fetch;
const storage = { getItem: () => null, setItem: () => undefined, removeItem: () => undefined };
Object.defineProperty(globalThis, "window", {
  configurable: true,
  value: {
    location: { search: "", hash: "", pathname: "/", origin: "http://127.0.0.1:4781", href: "http://127.0.0.1:4781/" },
    localStorage: storage,
    sessionStorage: storage,
  },
});
const signals: AbortSignal[] = [];
globalThis.fetch = ((_input: RequestInfo | URL, init?: RequestInit) => {
  if (init?.signal) signals.push(init.signal);
  return new Promise(() => undefined);
}) as typeof fetch;
try {
  const error = await readJsonInTime("/v1/runtime", {}, 20).then(() => null, (caught: Error) => caught);
  assert.ok(error !== null && guardIsUnreachable(error.message), "a hung read ends and counts as no answer");
  assert.ok(signals.length > 0 && signals.every((signal) => signal.aborted), "a hung request is cancelled");
  const caller = new AbortController();
  signals.length = 0;
  const pending = readJsonInTime("/v1/runtime", { signal: caller.signal }, 50).catch(() => undefined);
  await new Promise((resolve) => setTimeout(resolve, 5));
  caller.abort();
  assert.ok(signals.length > 0 && signals.every((signal) => signal.aborted), "the caller can cancel the request");
  await pending;
} finally {
  globalThis.fetch = realFetch;
}
