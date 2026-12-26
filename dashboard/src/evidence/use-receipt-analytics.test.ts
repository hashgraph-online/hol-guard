import assert from "node:assert/strict";

import { dropAnalyticsFromBefore, loadReceiptAnalyticsCached } from "./use-receipt-analytics";

type Answer = (body: unknown) => void;

const answers: Answer[] = [];
const memory = new Map<string, string>();
const storage = {
  getItem: (key: string) => memory.get(key) ?? null,
  setItem: (key: string, value: string) => void memory.set(key, value),
  removeItem: (key: string) => void memory.delete(key),
};
Object.assign(globalThis, {
  window: {
    location: { search: "", hash: "", origin: "http://127.0.0.1:4781", href: "http://127.0.0.1:4781/", pathname: "/" },
    sessionStorage: storage,
    localStorage: storage,
    setTimeout,
    clearTimeout,
  },
  fetch: () => new Promise((resolve) => {
    answers.push((body) => resolve(new Response(JSON.stringify(body), { headers: { "Content-Type": "application/json" } })));
  }),
});

const analytics = (day: string) => ({ daily_activity: [{ date_key: day, total: 1 }], trend_buckets: [], by_harness: [], top_artifacts: [] });
const dayOf = (data: { daily_activity: { date_key: string }[] }) => data.daily_activity[0]?.date_key;
const untilRead = async (count: number) => {
  for (let turn = 0; turn < 50 && answers.length < count; turn += 1) await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(answers.length, count);
};

const older = loadReceiptAnalyticsCached(true);
await untilRead(1);
const newer = loadReceiptAnalyticsCached(true);
await untilRead(2);

answers[1](analytics("2026-01-02"));
assert.equal(dayOf(await newer), "2026-01-02");
answers[0](analytics("2026-01-01"));
await older;
assert.equal(dayOf(await loadReceiptAnalyticsCached()), "2026-01-02", "an older answer that arrives last does not replace the newer one");

dropAnalyticsFromBefore(0);
assert.equal(dayOf(await loadReceiptAnalyticsCached()), "2026-01-02", "without an outage the answer is reused");
dropAnalyticsFromBefore(1);
const afterOutage = loadReceiptAnalyticsCached();
await untilRead(3);
answers[2](analytics("2026-01-03"));
assert.equal(dayOf(await afterOutage), "2026-01-03", "an answer from before an outage is not reused after it");

console.log("use-receipt-analytics.test.ts: all assertions passed");
