import assert from "node:assert/strict";
import { parseUsageMeter } from "./usage-api";
import { afterSummary } from "./usage-panel";

const totals = { uncached_input_tokens: 45_000, cached_input_tokens: 190_000, cache_write_tokens: 10_000, output_tokens: 50, requests: 5, compactions: 2 };

// No summary, or records counted before Guard kept these numbers: nothing to say.
assert.equal(afterSummary(totals), null);
assert.equal(afterSummary({ ...totals, after_summary_tokens: 0, after_summary_requests: 0 }), null);
// 135,000 of 245,000 tokens over four requests.
assert.deepEqual(afterSummary({ ...totals, after_summary_tokens: 135_000, after_summary_requests: 4 }), { size: 34_000, share: 56 });
// Below one percent there is nothing worth a line.
assert.equal(afterSummary({ ...totals, after_summary_tokens: 2_000, after_summary_requests: 1 }), null);

const tool = (extra: object) => ({ harness: "codex", sessions: 1, totals: { ...totals, ...extra }, recent: [] });
const body = (extra: object) => ({ state: "ready", window_days: 7, today: [], week: [tool(extra)], unread: [] });
assert.equal(parseUsageMeter(body({})).week[0].totals.after_summary_tokens, undefined);
assert.equal(parseUsageMeter(body({ after_summary_tokens: 9, after_summary_requests: 1 })).week[0].totals.after_summary_tokens, 9);
assert.throws(() => parseUsageMeter(body({ after_summary_tokens: "9" })));

console.log("usage-panel tests passed");
