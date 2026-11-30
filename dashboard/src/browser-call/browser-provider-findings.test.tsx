import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

import { parseBrowserCard } from "../mcp-call/browser-card";
import { checkedAgo, parseProviderFindings } from "./browser-provider-finding-model";
import { BrowserProviderFindings } from "./browser-provider-findings";

const row = {
  provider_id: "provider.exampleshield",
  provider_name: "ExampleShield",
  capability: "browser.origin-reputation",
  verdict: "danger",
  state: "fresh",
  reason_labels: ["Reported for phishing", "Registered recently", "Looks like another site", "Serves malware"],
  observed_at_ms: 1_000,
};

// Closed shapes only: a row with an unknown verdict, capability or state, a bad id or provider text is left off.
const rows = parseProviderFindings([
  row,
  { ...row, provider_id: "provider.second", verdict: "ok", reason_labels: [], sponsored: true },
  { ...row, provider_id: "provider.third", verdict: "safe" },
  { ...row, provider_id: "command.git" },
  { ...row, provider_id: "provider.fifth", capability: "browser.unknown" },
  { ...row, provider_id: "provider.sixth", state: "online" },
  { ...row, provider_id: "provider.seventh", provider_name: "Example‮Shield" },
  "provider.eighth",
]);
assert.deepEqual(rows.map((item) => item.provider_id), ["provider.exampleshield", "provider.second"]);
assert.equal(rows[0].reason_labels.length, 3, "at most three reason labels");
assert.equal(rows[0].sponsored, false);
assert.equal(rows[1].sponsored, true);
assert.deepEqual(parseProviderFindings("not a list"), []);
assert.deepEqual(
  parseProviderFindings([{ ...row, reason_labels: ["Fine", "Hidden​text", 7, "Fine"] }])[0].reason_labels,
  ["Fine"],
);

assert.equal(checkedAgo(1_000, 3_000), "checked just now");
assert.equal(checkedAgo(1_000, 41_000), "checked 40 s ago");
assert.equal(checkedAgo(1_000, 1_000 + 5 * 60_000), "checked 5 min ago");
assert.equal(checkedAgo(10_000, 1_000), "checked just now", "a clock behind the answer is not negative");

const sponsoredIds = new Set(["provider.second"]);
const html = renderToStaticMarkup(createElement(BrowserProviderFindings, { findings: rows, nowMs: 41_000, sponsoredIds }));
assert.match(html, /Provider findings/);
assert.match(html, /ExampleShield/);
assert.match(html, /Site reputation/);
assert.match(html, /data-provider-verdict="danger"[^>]*>Flagged as dangerous</);
assert.match(html, /Reported for phishing/);
assert.doesNotMatch(html, /Serves malware/);
assert.match(html, /checked 40 s ago/);
assert.match(html, /provider\.second[\s\S]*data-provider-sponsor[^>]*>Sponsor</);
assert.equal(html.match(/data-provider-sponsor/g)?.length, 1, "only the provider with a live placement");
assert.match(html, /No problems found/);

// BP-T142: the label comes only from a live discovery placement. A row's own `sponsored` flag
// labels nothing, and with no placements (discovery off, offline or not ready) nothing is labeled.
const unplaced = renderToStaticMarkup(
  createElement(BrowserProviderFindings, { findings: rows, nowMs: 41_000, sponsoredIds: new Set<string>() }),
);
assert.doesNotMatch(unplaced, /Sponsor/);
const feedOnly = renderToStaticMarkup(createElement(BrowserProviderFindings, { findings: rows, nowMs: 41_000 }));
assert.doesNotMatch(feedOnly, /Sponsor/, "the feed has not loaded on first render");

// A row without a fresh answer names its state and never shows a verdict or reasons.
const stale = parseProviderFindings([{ ...row, state: "rate_limited" }]);
const staleHtml = renderToStaticMarkup(createElement(BrowserProviderFindings, { findings: stale, nowMs: 41_000 }));
assert.match(staleHtml, /Provider is limiting requests/);
assert.doesNotMatch(staleHtml, /Flagged as dangerous|Reported for phishing/);

// A provider that never answered for the site (BP-T152) shows the outage and no answer age.
const missing = parseProviderFindings([
  { ...row, verdict: "unknown", state: "unavailable", reason_labels: [], observed_at_ms: 0 },
]);
const missingHtml = renderToStaticMarkup(createElement(BrowserProviderFindings, { findings: missing, nowMs: 41_000 }));
assert.match(missingHtml, /Could not reach the provider/);
assert.doesNotMatch(missingHtml, /checked/);

// "Stop asking for this reason" (BP-T177): only on a fresh row, only valid codes with plain labels.
const offer = { reason_code: "phishing", reason_label: "Reported for phishing" };
const offered = parseProviderFindings([
  {
    ...row,
    quiet_offers: [offer, offer, { reason_code: "Bad Code", reason_label: "Bad" }, { reason_code: "scam", reason_label: "Scam‮" }, "x"],
  },
  { ...row, provider_id: "provider.stale", state: "stale", quiet_offers: [offer] },
]);
assert.deepEqual(offered[0].quiet_offers, [offer], "one offer per code; malformed offers dropped");
assert.deepEqual(offered[1].quiet_offers, [], "a row without a fresh answer offers nothing");
assert.deepEqual(rows[0].quiet_offers, [], "no offer unless Core sent one");
const offeredHtml = renderToStaticMarkup(createElement(BrowserProviderFindings, { findings: offered, nowMs: 41_000 }));
assert.equal(offeredHtml.match(/Stop asking for/g)?.length, 1);
assert.match(offeredHtml, /<button type="button"[^>]*>Stop asking for “Reported for phishing” from ExampleShield<\/button>/);
assert.doesNotMatch(html, /Stop asking for/);

assert.equal(renderToStaticMarkup(createElement(BrowserProviderFindings, { findings: [] })), "");

// The card parser keeps Guard's own facts and adds the rows Core attached.
const card = parseBrowserCard({
  headline: "Example Agent wants to open shop.example.test",
  verb: "navigate",
  site: { origin: "https://shop.example.test" },
  profile_line: "shared",
  detail: {},
  risk_chips: ["cookies"],
  provider_findings: [row],
  choices: ["allow_once", "always_allow", "deny"],
});
if (card === null) throw new Error("card parses");
assert.deepEqual(card.risk_chips, ["cookies"]);
assert.equal(card.provider_findings.length, 1);
assert.equal(card.more_provider_findings, 0, "no count when Core folded nothing");

// Core shows three rows and counts the rest (BP-T178); a malformed count is no count.
const folded = (more: unknown) =>
  parseBrowserCard({
    headline: "Example Agent wants to open shop.example.test",
    verb: "navigate",
    site: {},
    profile_line: "shared",
    detail: {},
    risk_chips: [],
    provider_findings: [row],
    more_provider_findings: more,
    choices: [],
  })?.more_provider_findings;
assert.equal(folded(1), 1);
assert.equal(folded(-2), 0);
assert.equal(folded("3"), 0);
assert.equal(folded(1.5), 0);
const oneMore = renderToStaticMarkup(createElement(BrowserProviderFindings, { findings: rows, more: 1, nowMs: 41_000 }));
assert.match(oneMore, /data-provider-more="1"[^>]*>1 more provider</);
const twoMore = renderToStaticMarkup(createElement(BrowserProviderFindings, { findings: rows, more: 2, nowMs: 41_000 }));
assert.match(twoMore, />2 more providers</);
assert.doesNotMatch(html, /more provider/);

console.log("browser provider findings tests passed");
