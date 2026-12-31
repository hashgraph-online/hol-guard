import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { normalizeGrants, previewHistory } from "./browser-area-api";
import { normalizeHistory } from "./browser-area-history";
import { ForgetDeviceSection, HistorySection, historyText } from "./browser-area-history-section";
import { GrantsSection } from "./browser-area-live-sections";
import { previewQuestion } from "./browser-area-model";

const noop = () => undefined;
const row = {
  session: "s1",
  harness: "codex",
  browser: "isolated",
  provider: null,
  first_unix: 1_900_000_000,
  last_unix: 1_900_000_060,
  summary: "Visited 2 sites, typed on 1, 0 blocked.",
  steps: [
    { step: "open", site: "shop.example.test", times: 2, title: "Private page" },
    { step: "type", site: null, times: 1 },
    { step: "read", site: "docs.example.test", times: 0 },
  ],
};
const kept = normalizeHistory({ sessions: [row, { ...row, session: "s2", summary: "" }, null], kept_days: 30 });
if (kept === null) throw new Error("the sessions were not read");
const history = kept;
assert.equal(history.older, 0);
assert.equal(history.rows.length, 1, "a row without its summary is dropped");
assert.equal(normalizeHistory(null), null);

const text = historyText(history);
assert.equal(
  text,
  "2030-03-17 17:46 UTC to 2030-03-17 17:47 UTC, codex, Throwaway browser\nVisited 2 sites, typed on 1, 0 blocked.\n- open shop.example.test, 2 times\n- type a page with no known site, 1 time",
);

const markup = renderToStaticMarkup(createElement(HistorySection, { history, loadError: null, busy: false, onChange: noop }));
assert.match(markup, /Visited 2 sites, typed on 1, 0 blocked\./);
assert.match(markup, /Copy the browser history to clipboard/);
assert.match(markup, /Forget this history/);
assert.doesNotMatch(markup, /Private page/);
const empty = renderToStaticMarkup(createElement(HistorySection, { history: { rows: [], older: 0 }, loadError: null, busy: false, onChange: noop }));
assert.match(empty, /No agent used a browser in the last 30 days/);
assert.doesNotMatch(empty, /Forget this history/);
const many = Array.from({ length: 12 }, (_, index) => ({ ...history.rows[0], session: `s${index}` }));
const long = { rows: many, older: 3 };
const longMarkup = renderToStaticMarkup(createElement(HistorySection, { history: long, loadError: null, busy: false, onChange: noop }));
assert.match(longMarkup, /2 older sessions are in the text below/);
assert.match(longMarkup, /3 older sessions are kept but not listed\./);
assert.match(historyText(long), /\n\n3 older sessions are kept but not listed\.$/);
const failed = renderToStaticMarkup(createElement(HistorySection, { history: null, loadError: "browser_request_failed", busy: false, onChange: noop }));
assert.match(failed, /Guard could not load the recent sessions/);
assert.match(failed, /Forget this history/);
assert.doesNotMatch(failed, /No agent used a browser/);

const device = renderToStaticMarkup(createElement(ForgetDeviceSection, { busy: false, onChange: noop }));
assert.match(device, /Blocked sites and saved browser passwords stay/);
assert.match(previewQuestion(previewHistory()), /^Forget the recent sessions\?/);
assert.match(
  previewQuestion({ kind: "device", subject: "this device", settled: false, rowCount: 1, challenge: "c", body: {} }),
  /removes 1 live grant, the recent sessions/,
);

const grant = { decision_id: 1, harness: "codex", target: "site" };
const grants = normalizeGrants({
  grants: [
    { ...grant, last_used_unix: 1_900_000_000, unused_days: 3, unused: false },
    { ...grant, decision_id: 2, last_used_unix: null, unused_days: 41, unused: true },
  ],
});
assert.deepEqual(grants.map((entry) => entry.staleDays), [null, 41]);
const listed = renderToStaticMarkup(createElement(GrantsSection, { grants, density: "simple", busy: false, onChange: noop }));
assert.match(listed, /Not used for 41 days\. Remove\?/);
assert.equal(listed.match(/Remove\?/g)?.length, 1);
